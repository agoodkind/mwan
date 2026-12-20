// Package clock provides the canonical wall-clock seam for production code.
package clock

import "time"

// Clock is the canonical wall-clock seam injected into time-sensitive code.
type Clock interface {
	Now() time.Time
}

// Real reads the wall clock in production callers.
type Real struct{}

// Now reads the host wall clock for production controller, DHCP, and
// notification timers that inject clock.Real.
//
// Now delegates directly to [time.Now] with no caching or monotonic-offset
// adjustment, returning the current local wall-clock timestamp.
//
// Example:
//
//	Input:  DHCPv4 lease renewal scheduler checks current time
//	Output: host wall-clock timestamp returned from [time.Now].
func (Real) Now() time.Time {
	return time.Now()
}
