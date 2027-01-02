package netlink

// Monitor overflow ordering tests verify that Monitor.emit drains queued deltas
// and enqueues EvObservationStale before logging the queue-full warning.
//
// Example:
//
//	Filling Events with EvRouteAdded items and calling emit delivers
//	EvObservationStale as the first queued item when the overflow log fires.

import (
	"context"
	"log/slog"
	"testing"

	"goodkind.io/mwan/core/netstate"
)

type overflowLogHookHandler struct {
	onRecord func(slog.Record)
}

func (h *overflowLogHookHandler) Enabled(_ context.Context, _ slog.Level) bool {
	return true
}

func (h *overflowLogHookHandler) Handle(_ context.Context, record slog.Record) error {
	if h.onRecord != nil {
		h.onRecord(record)
	}

	return nil
}

func (h *overflowLogHookHandler) WithAttrs(_ []slog.Attr) slog.Handler {
	return h
}

func (h *overflowLogHookHandler) WithGroup(_ string) slog.Handler {
	return h
}

func TestMonitorEmitMarksStaleBeforeLoggingOverflow(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	monitor := new(Monitor)
	monitor.cancelled = ctx.Done()
	monitor.cfg = MonitorConfig{
		Iface:        "enexample0",
		ConnectionID: "stable-example",
		Connection:   nil,
	}
	monitor.Events = make(chan netstate.Event, 2)
	monitor.resync = make(chan struct{}, 1)

	var (
		loggedOverflow bool
		firstEvent     netstate.Event
		hadFirstEvent  bool
		extraQueued    int
	)

	handler := &overflowLogHookHandler{
		onRecord: func(record slog.Record) {
			if record.Message != "monitor: Events channel full; requesting snapshot" {
				return
			}

			loggedOverflow = true

			select {
			case firstEvent = <-monitor.Events:
				hadFirstEvent = true
			default:
			}

			extraQueued = len(monitor.Events)
		},
	}
	monitor.log = slog.New(handler)

	for range cap(monitor.Events) {
		var queued netstate.Event
		queued.Kind = netstate.EvRouteAdded
		queued.Iface = "enexample0"
		queued.Dest = "198.18.2.49/32"
		monitor.Events <- queued
	}

	var overflow netstate.Event
	overflow.Kind = netstate.EvRouteAdded
	overflow.Iface = "enexample0"
	overflow.Dest = "198.18.2.50/32"
	monitor.emit(ctx, overflow)

	if !loggedOverflow {
		t.Fatal("emit did not log event queue overflow warning")
	}

	if !hadFirstEvent {
		t.Fatal("Events channel was empty when overflow warning was logged")
	}

	if firstEvent.Kind != netstate.EvObservationStale ||
		firstEvent.Reason != "event queue overflow" {
		t.Fatalf(
			"first queued event when overflow logged = %+v, want netstate.EvObservationStale(event queue overflow)",
			firstEvent,
		)
	}

	if extraQueued != 0 {
		t.Fatalf("extra queued events after stale marker = %d, want 0", extraQueued)
	}

	if len(monitor.resync) != 1 {
		t.Fatalf("resync signal count = %d, want 1", len(monitor.resync))
	}
}
