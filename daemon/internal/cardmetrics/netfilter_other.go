//go:build !linux

package cardmetrics

// Non-Linux stub for netfilter conntrack collection so cross-platform builds
// succeed without Linux netlink sockets.
//
// Example:
//
//	Input:  context on macOS
//	Output: nil ConntrackMetrics and unsupported-platform error

import (
	"context"
	"errors"
)

var errConntrackUnsupported = errors.New("conntrack netlink requires Linux")

// CollectConntrack returns errConntrackUnsupported on non-Linux hosts.
//
// Example:
//
//	Input:  context on macOS
//	Output: nil ConntrackMetrics with errConntrackUnsupported
func CollectConntrack(
	_ context.Context,
	_ *uint32,
	_ *uint32,
) (*ConntrackMetrics, error) {
	return nil, errConntrackUnsupported
}
