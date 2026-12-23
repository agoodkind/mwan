// Package host provides pure-Go Linux load-host
// primitives for netlink routes and MTUs, namespace
// UDP sockets, nftables fault drop rules, and
// SIOCETHTOOL link and port statistics.
//
// Example:
//
//	VerifyManagementRoute("192.0.2.10:50051", "ens1f1")
//	fails if Linux routes 192.0.2.10 out nic0 instead
//	of ens1f1.
package host

import (
	"errors"
	"sync"
	"sync/atomic"
)

// FaultTableName is the isolated nftables inet table
// owned by mwan-fieldtest for prove fault injection.
const FaultTableName = "fieldtest_fault"

var (
	// ErrUnsupportedPlatform reports that Linux host
	// operations are unavailable on this OS.
	ErrUnsupportedPlatform = errors.New("linux host operations require linux")
	// ErrWrongManagementInterface reports that the
	// kernel route to the gateway management host uses
	// a different interface than lab.json specifies.
	ErrWrongManagementInterface = errors.New("gateway management route uses wrong interface")
	// ErrInvalidRoute reports malformed route parameters.
	ErrInvalidRoute = errors.New("invalid route specification")
	// ErrInvalidDropCount reports a non-positive drop
	// count requested for InstallDropRule.
	ErrInvalidDropCount = errors.New("drop count must be positive")
)

// LinkInfo records carrier status and negotiated link
// speed in megabits per second.
type LinkInfo struct {
	LinkUp    bool
	SpeedMbps int
}

// PortStats records packet and drop counters for one
// network interface on the load host.
type PortStats struct {
	RxPackets uint64
	TxPackets uint64
	RxDropped uint64
	TxDropped uint64
	HasData   bool
}

// RouteEvent records one route addition or deletion
// observed by a netlink RouteWatcher.
type RouteEvent struct {
	Added   bool
	Deleted bool
	Dst     string
}

// RouteWatcher records live route add and delete
// events inside one Linux network namespace.
type RouteWatcher struct {
	mu      sync.Mutex
	events  []RouteEvent
	stopped atomic.Bool
	cancel  func()
}

// NewRouteWatcher constructs a RouteWatcher backed by
// cancel for stopping the underlying subscription.
//
// Callstack: host > [NewRouteWatcher]
//
// Called by:
//
//	WatchRoutes (ip_linux.go)
//	unit tests (host_test.go)
//
// What it does:
//  1. Initializes an empty event buffer and stores
//     the cancel hook.
//
// Example:
//
//	A fresh RouteWatcher has zero events and reports
//	Stopped() == false.
func NewRouteWatcher(cancel func()) *RouteWatcher {
	return &RouteWatcher{
		mu:      sync.Mutex{},
		events:  nil,
		stopped: atomic.Bool{},
		cancel:  cancel,
	}
}

// Record appends one route event to the watcher log.
//
// Callstack: host > [Record]
//
// Called by:
//
//	WatchRoutes goroutine (ip_linux.go)
//	unit tests (host_test.go)
//
// What it does:
//  1. Stores event under lock for later inspection.
//
// Example:
//
//	Recording RouteEvent{Deleted: true, Dst: "0.0.0.0/0"}
//	makes RemovedRoutes return that event.
func (watcher *RouteWatcher) Record(event RouteEvent) {
	watcher.mu.Lock()
	defer watcher.mu.Unlock()

	watcher.events = append(watcher.events, event)
}

// MarkStopped marks the watcher stream as terminated.
//
// Callstack: host > [MarkStopped]
//
// Called by:
//
//	WatchRoutes goroutine (ip_linux.go)
//	Close (host.go)
//
// What it does:
//  1. Sets the atomic stopped flag to true.
//
// Example:
//
//	If the netlink socket closes unexpectedly,
//	MarkStopped causes NoRouteRemoved to report
//	not_measured.
func (watcher *RouteWatcher) MarkStopped() {
	watcher.stopped.Store(true)
}

// Stopped reports whether the route watcher stopped.
//
// Callstack: harness > [host]
//
// Called by:
//
//	NoRouteRemoved (harness/harness.go)
//
// What it does:
//  1. Reads the atomic stopped flag.
//
// Example:
//
//	Returns false while the netlink route subscription
//	is active.
func (watcher *RouteWatcher) Stopped() bool {
	if watcher == nil {
		return true
	}

	return watcher.stopped.Load()
}

// Close cancels the route subscription and marks the
// watcher stopped.
//
// Callstack: harness > [host]
//
// Called by:
//
//	deferred cleanup in harness
//
// What it does:
//  1. Calls cancel when set and marks stopped.
//
// Example:
//
//	Closing the watcher after a test releases its
//	netlink subscription goroutine.
func (watcher *RouteWatcher) Close() {
	if watcher == nil {
		return
	}

	if watcher.cancel != nil {
		watcher.cancel()
	}

	watcher.stopped.Store(true)
}

// Events returns a copy of every recorded route event.
//
// Callstack: harness > [host]
//
// What it does:
//  1. Copies all recorded events under lock.
//
// Example returned slice:
//
//	[]RouteEvent{{Added: true, Dst: "198.51.100.128/32"}}
func (watcher *RouteWatcher) Events() []RouteEvent {
	if watcher == nil {
		return nil
	}

	watcher.mu.Lock()
	defer watcher.mu.Unlock()

	copied := make([]RouteEvent, len(watcher.events))
	copy(copied, watcher.events)

	return copied
}

// RemovedRoutes returns all recorded route deletions.
//
// Callstack: harness > [host]
//
// Called by:
//
//	NoRouteRemoved (harness/harness.go)
//
// What it does:
//  1. Filters recorded events for Deleted == true.
//
// Example:
//
//	When RemoveRoute deletes 0.0.0.0/0 during prove,
//	RemovedRoutes returns that event.
func (watcher *RouteWatcher) RemovedRoutes() []RouteEvent {
	if watcher == nil {
		return nil
	}

	watcher.mu.Lock()
	defer watcher.mu.Unlock()

	var removed []RouteEvent

	for _, event := range watcher.events {
		if event.Deleted {
			removed = append(removed, event)
		}
	}

	return removed
}
