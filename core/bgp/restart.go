package bgp

import (
	"net/netip"
	"slices"
	"time"
)

// ShouldStopRetaining decides whether planned shutdown should
// stop GoBGP with AllowGracefulRestart per RFC 4724.
//
// Callstack: bgp > session > [ShouldStopRetaining]
//
// What it does:
//  1. ShouldStopRetaining returns true only when
//     graceful restart is configured, the session is
//     established, and the peer negotiated IPv6 GR.
//
// Example result:
//
//	true
func ShouldStopRetaining(
	gracefulRestartSeconds uint32,
	established bool,
	peerIPv6GRCapable bool,
) bool {
	return gracefulRestartSeconds > 0 && established && peerIPv6GRCapable
}

// RetainedTracker tracks prefixes retained across a planned
// daemon restart until End-of-RIB or the deadline timer fires.
type RetainedTracker struct {
	active     bool
	prefixes   map[netip.Prefix]struct{}
	timer      Timer
	generation uint64
}

// NewRetainedTracker returns an inactive RetainedTracker.
//
// Callstack: bgp > session > [NewRetainedTracker]
//
// What it does:
//  1. NewRetainedTracker allocates the prefix map and
//     leaves retention inactive until Start runs.
//
// Example initial generation:
//
//	0
func NewRetainedTracker() *RetainedTracker {
	return &RetainedTracker{
		active:     false,
		prefixes:   make(map[netip.Prefix]struct{}),
		timer:      Timer{stop: nil},
		generation: 0,
	}
}

// Start activates route retention for prefixes and schedules
// onExpire using clock at deadline. It returns the generation
// token that guards timer callbacks from stale firings.
//
// Callstack: bgp > session > [Start]
//
// What it does:
//  1. Start records masked prefixes, increments the
//     generation counter, and arms the deadline timer.
//
// Example generation token:
//
//	1
func (r *RetainedTracker) Start(
	prefixes []netip.Prefix,
	deadline time.Time,
	clock Clock,
	onExpire func(generation uint64),
) uint64 {
	r.stopTimer()
	r.active = true
	clear(r.prefixes)

	for _, prefix := range prefixes {
		r.prefixes[prefix.Masked()] = struct{}{}
	}

	r.generation++
	generation := r.generation
	if clock != nil && onExpire != nil {
		wait := deadline.Sub(clock.Now())
		r.timer = clock.AfterFunc(
			wait,
			func() {
				onExpire(generation)
			},
		)
	}

	return generation
}

// Active reports whether route retention is currently active.
//
// Callstack: bgp > session > [Active]
//
// What it does:
//  1. Active returns true between Start and End or
//     Cancel.
//
// Example value:
//
//	false
func (r *RetainedTracker) Active() bool {
	return r.active
}

// Generation returns the active retention generation token.
//
// Callstack: bgp > session > [Generation]
//
// What it does:
//  1. Generation returns the monotonic counter
//     assigned by the latest Start call.
//
// Example value:
//
//	1
func (r *RetainedTracker) Generation() uint64 {
	return r.generation
}

// MatchesGeneration reports whether retention is active for
// the given generation token.
//
// Callstack: bgp > session > [MatchesGeneration]
//
// What it does:
//  1. MatchesGeneration rejects stale timer callbacks
//     after a newer retention window or Cancel runs.
//
// Example value:
//
//	true
func (r *RetainedTracker) MatchesGeneration(generation uint64) bool {
	return r.active && r.generation == generation
}

// MarkReceived removes prefix from the retained set when the
// peer re-announces or explicitly withdraws it.
//
// Callstack: bgp > session > [MarkReceived]
//
// What it does:
//  1. MarkReceived deletes the masked prefix when
//     present and reports whether the entry existed.
//
// Example result:
//
//	true
func (r *RetainedTracker) MarkReceived(prefix netip.Prefix) bool {
	masked := prefix.Masked()
	if _, exists := r.prefixes[masked]; !exists {
		return false
	}

	delete(r.prefixes, masked)

	return true
}

// End deactivates retention, stops the deadline
// timer, and returns remaining retained prefixes.
//
// Callstack: bgp > [graceful restart]
//
// Called by:
//
//	Session End-of-RIB and expiry handlers (session.go)
//
// Calls:
//   - stopTimer (restart.go)
//   - Prefixes (restart.go)
//
// What it does:
//  1. Marks retention inactive and cancels any
//     pending expiry timer.
//  2. Returns the unrefreshed prefixes sorted.
//
// Example:
//
//	When End-of-RIB arrives before the timer fires,
//	End returns stale prefixes ready to delete.
func (r *RetainedTracker) End() []netip.Prefix {
	r.active = false
	r.stopTimer()
	remaining := r.Prefixes()
	clear(r.prefixes)

	return remaining
}

// Cancel stops the deadline timer and clears all retained
// prefixes without reporting them for withdrawal.
//
// Callstack: bgp > session > [Cancel]
//
// What it does:
//  1. Stops the active retention timer and discards
//     tracked prefixes without withdrawing routes.
//
// Example prefixes after cancel:
//
//	[]netip.Prefix{}
func (r *RetainedTracker) Cancel() {
	r.active = false
	r.stopTimer()
	clear(r.prefixes)
	r.generation++
}

// Prefixes returns a sorted snapshot of retained prefixes.
//
// Callstack: bgp > session > [Prefixes]
//
// What it does:
//  1. Prefixes copies and sorts all remaining retained
//     prefixes in canonical order.
//
// Example output:
//
//	[]netip.Prefix{}
func (r *RetainedTracker) Prefixes() []netip.Prefix {
	if len(r.prefixes) == 0 {
		return nil
	}

	out := make([]netip.Prefix, 0, len(r.prefixes))
	for prefix := range r.prefixes {
		out = append(out, prefix)
	}

	slices.SortFunc(out, netip.Prefix.Compare)

	return out
}

// Len returns the number of prefixes still retained.
//
// Callstack: bgp > session > [Len]
//
// What it does:
//  1. Len counts prefixes that still await refresh
//     or withdrawal from the peer.
//
// Example count:
//
//	0
func (r *RetainedTracker) Len() int {
	return len(r.prefixes)
}

func (r *RetainedTracker) stopTimer() {
	r.timer.Stop()
	r.timer = Timer{stop: nil}
}
