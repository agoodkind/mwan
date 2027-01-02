// Package watch observes link and address events for
// configured connections and records observations into
// the shared wanstate store.
package watch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

var errObserverPanicked = errors.New("ownership observer panicked")

// StreamSource opens one link, address, and route event
// stream for a configured connection.
type StreamSource interface {
	WatchConnection(
		ctx context.Context,
		log *slog.Logger,
		connection interfaceintent.Connection,
	) <-chan netstate.Event
}

// StreamSourceFunc adapts a function to StreamSource.
type StreamSourceFunc func(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
) <-chan netstate.Event

// WatchConnection opens an event stream through f.
//
// Callstack: start > watch > [stream] > backend
//
// Called by:
//
//	startObservers (watch.go)
//
// What it does:
//  1. Invokes the wrapped function to start watching
//     one connection.
//
// Example:
//
//	Unit tests pass a StreamSourceFunc returning a
//	channel to drive wanstate in memory.
func (f StreamSourceFunc) WatchConnection(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
) <-chan netstate.Event {
	return f(ctx, log, connection)
}

// Service manages observation goroutines for active
// connections.
type Service struct {
	log         *slog.Logger
	store       *wanstate.Store
	source      StreamSource
	cancelCause context.CancelCauseFunc
	connections []interfaceintent.Connection
	stopCurrent func()
	mu          sync.Mutex
}

// New builds a link and address watcher that records
// events from source into store.
//
// Callstack: start > daemon > [watch] > backend
//
// Called by:
//
//	WatchRunner.Start (service.go)
//
// What it does:
//  1. Creates a stopped watch Service bound to log,
//     store, and source.
//
// Example:
//
//	Daemon startup creates one Service backed by
//	netlink so link changes update wanstate live.
func New(log *slog.Logger, store *wanstate.Store, source StreamSource) *Service {
	return &Service{
		log:         log,
		store:       store,
		source:      source,
		cancelCause: nil,
		connections: nil,
		stopCurrent: nil,
		mu:          sync.Mutex{},
	}
}

// Name returns the service identifier for daemon
// lifecycle logging.
//
// Callstack: start > daemon > [watch name]
//
// Called by:
//
//	WatchRunner.Name (service.go)
//
// What it does:
//  1. Returns the constant "watch" component label.
//
// Example:
//
//	Startup logs show component "watch" when
//	interface observers start.
func (*Service) Name() string {
	return "watch"
}

// Start launches one observer goroutine per configured
// connection.
//
// Callstack: start > daemon > [watch] > backend
//
// Called by:
//
//	WatchRunner.Start (service.go)
//
// Calls:
//   - startObservers (watch.go)
//
// What it does:
//  1. Stops any prior observer set if running.
//  2. Saves connections and cancelCause.
//  3. Launches event observers that record events
//     into wanstate.
//
// Example:
//
//	Startup calls Start with WAN and LAN links so
//	link transitions record into wanstate.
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
	s.stopCurrent = startObservers(ctx, s.log, s.store, s.source, connections, cancelCause)
}

// Replace swaps active observers when the connection
// list changes on SIGHUP.
//
// Callstack: reload > services > [watch] > backend
//
// Called by:
//
//	WatchRunner.ApplyReload (service.go)
//
// Calls:
//   - startObservers (watch.go)
//
// What it does:
//  1. Returns right away if next matches the active
//     connection slice.
//  2. Stops the previous observer goroutines.
//  3. Starts fresh observers for next when Start has
//     already run.
//
// Example:
//
//	Reloading network.json with a new uplink enwan2
//	restarts observers including enwan2.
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

	s.stopCurrent = startObservers(ctx, s.log, s.store, s.source, next, s.cancelCause)
}

// Stop cancels active observers and waits for every
// goroutine to exit.
//
// Callstack: stop > services > [watch]
//
// Called by:
//
//	WatchRunner.Stop (service.go)
//
// Calls:
//   - stopCurrent cleanup closure (watch.go)
//
// What it does:
//  1. Detaches stopCurrent under the mutex.
//  2. Cancels observer context and waits until all
//     observer goroutines return.
//
// Example:
//
//	SIGTERM calls Stop and blocks until every
//	observer goroutine exits cleanly.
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
	source StreamSource,
	connections []interfaceintent.Connection,
	cancel context.CancelCauseFunc,
) func() {
	ctx, stop := context.WithCancel(ctx)
	store.SetConnections(connections)

	if source == nil {
		return stop
	}

	var observers sync.WaitGroup

	for i := range connections {
		connection := connections[i]
		events := source.WatchConnection(ctx, log, connection)
		observers.Go(func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					err := fmt.Errorf(
						"ownership observer %s panicked: %w",
						connection.ID,
						errObserverPanicked,
					)
					if log != nil {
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
					}

					if cancel != nil {
						cancel(err)
					}
				}
			}()

			for {
				select {
				case <-ctx.Done():
					return
				case event, open := <-events:
					if !open {
						return
					}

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
