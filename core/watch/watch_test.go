package watch_test

import (
	"context"
	"log/slog"
	"sync"
	"testing"

	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/core/watch"
)

func TestServiceRecordsEventsAndReplacesConnections(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	var mu sync.Mutex
	channels := make(map[string]chan netstate.Event)

	source := watch.StreamSourceFunc(
		func(_ context.Context, _ *slog.Logger, conn interfaceintent.Connection) <-chan netstate.Event {
			ch := make(chan netstate.Event)
			mu.Lock()
			channels[conn.ID.String()] = ch
			mu.Unlock()

			return ch
		},
	)

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	svc := watch.New(slog.Default(), store, source)
	initial := []interfaceintent.Connection{
		{ID: connectionid.ID("wan-a"), Name: "enwan0"},
	}
	svc.Start(ctx, initial, cancel)
	defer svc.Stop()

	mu.Lock()
	chA := channels["wan-a"]
	mu.Unlock()
	if chA == nil {
		t.Fatal("expected stream for wan-a")
	}

	snapEvent := netstate.Event{
		Kind:         netstate.EvResync,
		ConnectionID: "wan-a",
		Iface:        "enwan0",
		Snapshot: &netstate.Snapshot{
			ConnectionID: "wan-a",
			Iface:        "enwan0",
			ActualIface:  "enwan0",
			IfIndex:      7,
			LinkUp:       true,
		},
	}
	// Two synchronous sends on the unbuffered channel guarantee the first
	// RecordObservation finished before inspecting store.
	chA <- snapEvent
	chA <- snapEvent

	if got := store.Snapshot().Connections["wan-a"].LinkState; got != "up" {
		t.Fatalf("wan-a LinkState = %q, want up", got)
	}

	next := []interfaceintent.Connection{
		{ID: connectionid.ID("wan-b"), Name: "enwan1"},
	}
	svc.Replace(ctx, next)

	mu.Lock()
	_, hasB := channels["wan-b"]
	mu.Unlock()
	if !hasB {
		t.Fatal("Replace did not open stream for wan-b")
	}
}
