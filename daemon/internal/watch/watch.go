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

// New constructs a kernel interface watcher writing observations to store.
//
// Startup calls New before invoking Start with the initial connection list.
// Calling Replace before Start stores the connections without launching
// goroutines.
//
// Example:
//
//	Daemon startup creates one Service with the shared wanstate store so link
//	and address events update live state outside controller reconciliation.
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

// Start launches kernel interface observers for connections.
//
// Each connection receives one netif monitor goroutine forwarding events to
// the wanstate store. A panic in any observer cancels the daemon context via
// cancelCause with errObserverPanicked.
//
// Example:
//
//	Daemon startup calls Start with WAN and LAN connections so link transitions
//	record into wanstate immediately after process startup.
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

// Replace restarts interface observers when next differs from the active list.
//
// A SIGHUP reload calls Replace after validating the new network document.
// Identical connection slices leave existing observer goroutines running.
//
// Example:
//
//	Reloading network.json after adding uplink enatt2 stops prior observers
//	and starts a fresh observer set including enatt2.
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

// Stop cancels all active observer goroutines and waits for them to exit.
//
// Daemon shutdown invokes Stop after canceling the root context so no monitor
// goroutine writes to wanstate after teardown begins.
//
// Example:
//
//	Receiving SIGTERM invokes Stop and blocks until every netlink observer
//	goroutine returns.
func (s *Service) Stop() {
	s.mu.Lock()
	stop := s.stopCurrent
	s.stopCurrent = nil
	s.mu.Unlock()

	if stop != nil {
		stop()
	}
}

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
