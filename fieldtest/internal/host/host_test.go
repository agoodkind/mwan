package host_test

import (
	"testing"

	"goodkind.io/mwan/fieldtest/internal/host"
)

func TestRouteWatcherLifecycle(t *testing.T) {
	canceled := false
	watcher := host.NewRouteWatcher(func() { canceled = true })
	if watcher.Stopped() {
		t.Fatal("fresh RouteWatcher must not be stopped")
	}

	watcher.Record(host.RouteEvent{
		Added: true,
		Dst:   "198.51.100.128/32",
	})
	watcher.Record(host.RouteEvent{
		Deleted: true,
		Dst:     "0.0.0.0/0",
	})

	events := watcher.Events()
	if len(events) != 2 {
		t.Fatalf("Events() len = %d, want 2", len(events))
	}

	removed := watcher.RemovedRoutes()
	if len(removed) != 1 || removed[0].Dst != "0.0.0.0/0" {
		t.Fatalf("RemovedRoutes() = %+v, want single 0.0.0.0/0 deletion", removed)
	}

	watcher.Close()
	if !canceled || !watcher.Stopped() {
		t.Fatalf("after Close: canceled=%t stopped=%t, want true/true", canceled, watcher.Stopped())
	}

	var nilWatcher *host.RouteWatcher
	if !nilWatcher.Stopped() || len(nilWatcher.Events()) != 0 ||
		len(nilWatcher.RemovedRoutes()) != 0 {
		t.Fatal("nil RouteWatcher must report stopped with zero events")
	}
}

func TestFaultTableName(t *testing.T) {
	if host.FaultTableName != "fieldtest_fault" {
		t.Fatalf("FaultTableName = %q, want fieldtest_fault", host.FaultTableName)
	}
}
