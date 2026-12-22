// Package watch observes kernel link and address state for configured
// connections and records observations into the shared wanstate store.
package watch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

var errObserverPanicked = errors.New("ownership observer panicked")

// Service manages netlink observation goroutines for the active connections.
//
// Daemon startup starts one Service per process, replaces its monitored
// connections after a SIGHUP reload, and stops it during shutdown.
type Service struct {
	log         *slog.Logger
	store       *wanstate.Store
	cancelCause context.CancelCauseFunc
	connections []interfaceintent.Connection
	stopCurrent func()
	mu          sync.Mutex
}

// New builds a link and address watcher that
// records kernel events into store.
//
// Callstack: start > daemon > [watch] > netif
//
// Called by:
//
//	WatchService Start (service.go)
//
// Calls:
//   - none (returns Service struct)
//
// What it does:
//  1. Creates a stopped watch Service bound to
//     log and the shared wanstate store.
//
// Example:
//
//	Daemon startup creates one Service so link
//	and address changes update wanstate live.
func New(log *slog.Logger, store *wanstate.Store) *Service {
	return &Service{
		log:         log,
		store:       store,
		cancelCause: nil,
		connections: nil,
		stopCurrent: nil,
		mu:          sync.Mutex{},
	}
}

// Name returns the service identifier for daemon lifecycle logging.
//
// Daemon startup reads Name when logging service start and shutdown events.
//
// Example:
//
//	Startup logs show component "watch" when interface observers start.
func (*Service) Name() string {
	return "watch"
}

// Start launches one netlink observer goroutine
// per configured connection.
//
// Callstack: start > daemon > [watch] > netif
//
// Called by:
//
//	WatchService Start (service.go)
//
// Calls:
//   - startObservers (watch.go)
//
// What it does:
//  1. Stops any prior observer set if running.
//  2. Saves connections and cancelCause.
//  3. Launches netlink monitors that record
//     events into wanstate.
//
// Example:
//
//	Startup calls Start with WAN and LAN links
//	so link transitions record into wanstate.
func (s *Service) Start(
	ctx context.Context,
	connections []interfaceintent.Connection,
	cancelCause context.CancelCauseFunc,
) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopCurrent != nil {
		s.stopCurrent()
	}

	s.cancelCause = cancelCause
	s.connections = connections
	s.stopCurrent = startObservers(ctx, s.log, s.store, connections, cancelCause)
}

// Replace swaps active netlink observers when
// the connection list changes on SIGHUP.
//
// Callstack: reload > services > [watch] > netif
//
// Called by:
//
//	WatchService Reload (service.go)
//
// Calls:
//   - startObservers (watch.go)
//
// What it does:
//  1. Returns right away if next matches the
//     active connection slice.
//  2. Stops the previous observer goroutines.
//  3. Starts fresh observers for next when Start
//     has already run.
//
// Example:
//
//	Reloading network.json with a new uplink
//	enatt2 restarts observers including enatt2.
func (s *Service) Replace(ctx context.Context, next []interfaceintent.Connection) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if reflect.DeepEqual(s.connections, next) {
		return
	}

	if s.stopCurrent != nil {
		s.stopCurrent()
		s.stopCurrent = nil
	}

	s.connections = next
	if ctx == nil || s.cancelCause == nil {
		return
	}

	s.stopCurrent = startObservers(ctx, s.log, s.store, next, s.cancelCause)
}

// Stop cancels active netlink observers and
// waits for every goroutine to exit.
//
// Callstack: stop > services > [watch]
//
// Called by:
//
//	WatchService Stop (service.go)
//
// Calls:
//   - stopCurrent cleanup closure (watch.go)
//
// What it does:
//  1. Detaches stopCurrent under the mutex.
//  2. Cancels observer context and waits until
//     all observer goroutines return.
//
// Example:
//
//	SIGTERM calls Stop and blocks until every
//	netlink observer goroutine exits cleanly.
func (s *Service) Stop() {
	s.mu.Lock()
	stop := s.stopCurrent
	s.stopCurrent = nil
	s.mu.Unlock()

	if stop != nil {
		stop()
	}
}

// startObservers seeds store connections and
// starts one netif.Monitor per connection.
//
// Callstack: start > watch > [observers] > netif
//
// Called by:
//
//	Service.Start, Service.Replace (watch.go)
//
// Calls:
//   - store.SetConnections (in wanstate)
//   - netif.NewMonitor (in netif)
//   - store.RecordObservation (in wanstate)
//
// What it does:
//  1. Writes the connection list into store.
//  2. Starts a panic-guarded goroutine per link
//     that records netlink events into store.
//  3. Returns a stop function that cancels and
//     waits for all observer goroutines.
func startObservers(
	ctx context.Context,
	log *slog.Logger,
	store *wanstate.Store,
	connections []interfaceintent.Connection,
	cancel context.CancelCauseFunc,
) func() {
	ctx, stop := context.WithCancel(ctx)
	store.SetConnections(connections)

	var observers sync.WaitGroup

	for i := range connections {
		connection := connections[i]
		config := netif.MonitorConfig{
			Iface:        connection.Name,
			ConnectionID: connection.ID.String(),
			Connection:   nil,
		}
		if connection.Link != nil {
			config.Connection = &connection
		}

		monitor := netif.NewMonitor(ctx, log, config)
		observers.Go(func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					err := fmt.Errorf(
						"ownership observer %s panicked: %w",
						connection.ID,
						errObserverPanicked,
					)
					log.ErrorContext(
						ctx,
						"controller: ownership observer panicked",
						"connection",
						connection.ID.String(),
						"recovered",
						recovered,
						"err",
						err,
					)
					cancel(err)
				}
			}()

			for {
				select {
				case <-ctx.Done():
					return
				case event := <-monitor.Events:
					store.RecordObservation(event)
				}
			}
		})
	}

	return func() {
		stop()
		observers.Wait()
	}
}
