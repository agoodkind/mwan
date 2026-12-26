//go:build firewall || protocol || systemd || netns

// Package testenv provides event-wait helpers that subscribe to the daemon
// gRPC WatchEvents stream over a Unix domain socket. Tests use these helpers
// to wait for live HealthTransition or ConfigChanged events with a deadline
// instead of polling daemon state.
//
// Example:
//
//	watcher := testenv.WatchDaemonEvents(t, socketPath, 5*time.Second)
//	watcher.WaitHealthTransition(t, "enwan0", "healthy", 10*time.Second)
package testenv

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	watchEventsBufferSize    = 64
	watchEventsConnectRetry  = 25 * time.Millisecond
	watchEventsCloseDeadline = 2 * time.Second
)

// EventWatcher buffers live daemon events from a WatchEvents gRPC stream.
type EventWatcher struct {
	conn      *grpc.ClientConn
	cancel    context.CancelFunc
	events    chan *mwanv1.DaemonEvent
	streamErr chan error
	done      chan struct{}
	closeOnce sync.Once
}

// WatchDaemonEvents opens a WatchEvents stream against the Unix domain socket
// at socketPath and starts buffering events in the background. It retries
// stream establishment until openTimeout expires and registers cleanup on t.
func WatchDaemonEvents(
	t *testing.T,
	socketPath string,
	openTimeout time.Duration,
) *EventWatcher {
	t.Helper()

	conn, err := grpc.NewClient(
		"unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("create WatchEvents gRPC client for %s: %v", socketPath, err)
	}

	client := mwanv1.NewMwanDaemonClient(conn)
	ctx, cancel := context.WithCancel(t.Context())
	deadline := time.Now().Add(openTimeout)

	var stream grpc.ServerStreamingClient[mwanv1.DaemonEvent]
	for {
		stream, err = client.WatchEvents(ctx, &mwanv1.WatchEventsRequest{})
		if err == nil {
			break
		}

		if time.Now().After(deadline) {
			cancel()
			_ = conn.Close()
			t.Fatalf("open WatchEvents stream on %s: %v", socketPath, err)
		}

		time.Sleep(watchEventsConnectRetry)
	}

	watcher := &EventWatcher{
		conn:      conn,
		cancel:    cancel,
		events:    make(chan *mwanv1.DaemonEvent, watchEventsBufferSize),
		streamErr: make(chan error, 1),
		done:      make(chan struct{}),
	}

	go watcher.readLoop(stream)

	t.Cleanup(watcher.Close)

	return watcher
}

func (w *EventWatcher) readLoop(stream grpc.ServerStreamingClient[mwanv1.DaemonEvent]) {
	defer close(w.done)

	for {
		event, err := stream.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case w.streamErr <- err:
				default:
				}
			}

			return
		}

		select {
		case w.events <- event:
		default:
			// Drop the oldest buffered event so the reader never blocks.
			select {
			case <-w.events:
			default:
			}

			w.events <- event
		}
	}
}

// Close cancels the WatchEvents stream, waits for the reader goroutine, and
// closes the underlying gRPC connection.
func (w *EventWatcher) Close() {
	w.closeOnce.Do(func() {
		w.cancel()
		_ = w.conn.Close()

		timer := time.NewTimer(watchEventsCloseDeadline)
		defer timer.Stop()

		select {
		case <-w.done:
		case <-timer.C:
		}
	})
}

// WaitEvent blocks until an event satisfies match or timeout expires.
func (w *EventWatcher) WaitEvent(
	t *testing.T,
	timeout time.Duration,
	match func(*mwanv1.DaemonEvent) bool,
	description string,
) *mwanv1.DaemonEvent {
	t.Helper()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case event := <-w.events:
			if match(event) {
				return event
			}
		case err := <-w.streamErr:
			t.Fatalf("WatchEvents stream failed while waiting for %s: %v", description, err)
		case <-timer.C:
			t.Fatalf("timed out after %s waiting for %s", timeout, description)
		}
	}
}

// WaitHealthTransition waits for a HealthTransition event on iface transitioning
// to newState within timeout.
func (w *EventWatcher) WaitHealthTransition(
	t *testing.T,
	iface string,
	newState string,
	timeout time.Duration,
) *mwanv1.HealthTransitionEvent {
	t.Helper()

	event := w.WaitEvent(
		t,
		timeout,
		func(ev *mwanv1.DaemonEvent) bool {
			transition := ev.GetHealthTransition()
			if transition == nil {
				return false
			}

			return transition.GetInterfaceName() == iface &&
				transition.GetNewState() == newState
		},
		"health transition "+iface+" -> "+newState,
	)

	return event.GetHealthTransition()
}

// WaitConfigChanged waits for the next ConfigChanged event within timeout.
func (w *EventWatcher) WaitConfigChanged(
	t *testing.T,
	timeout time.Duration,
) *mwanv1.ConfigChangedEvent {
	t.Helper()

	event := w.WaitEvent(
		t,
		timeout,
		func(ev *mwanv1.DaemonEvent) bool {
			return ev.GetConfigChanged() != nil
		},
		"config changed event",
	)

	return event.GetConfigChanged()
}
