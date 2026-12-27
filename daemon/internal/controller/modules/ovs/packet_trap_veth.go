//go:build !linux

package ovs

// OVS packet-trap veth creation uses Linux netlink. Non-Linux builds provide
// a no-op stub so cross-platform unit tests compile without Linux headers.
//
// Example:
//
//	ensurePacketTrapVeths(ctx, config) -> nil on macOS builds.

import (
	"context"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func ensurePacketTrapVeths(context.Context, ovsconfig.Config) error { return nil }
