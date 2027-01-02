package netlink

import (
	"context"
	"log/slog"

	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/netstate"
)

// BGPFIBAdapter implements core/bgp.FIBWriter and
// core/bgp.RouteLookup using Linux netlink route operations.
type BGPFIBAdapter struct{}

// NewBGPFIBAdapter constructs a netlink-backed BGP FIB adapter.
//
// The daemon runtime passes BGPFIBAdapter to core/bgp when reconciling
// learned routes and performing policy table lookups against Linux netlink.
//
// Example:
//
//	NewBGPFIBAdapter returns an adapter implementing core/bgp.FIBWriter
//	and core/bgp.RouteLookup.
func NewBGPFIBAdapter() BGPFIBAdapter {
	return BGPFIBAdapter{}
}

var (
	_ bgp.FIBWriter   = BGPFIBAdapter{}
	_ bgp.RouteLookup = BGPFIBAdapter{}
)

// ReconcileTableRoute installs or updates route via netlink.
//
// Core BGP orchestration invokes ReconcileTableRoute to converge learned
// routes inside the target kernel routing table.
//
// Example:
//
//	Reconciling a default route replaces the existing entry in table 254
//	and returns nil when netlink succeeds.
func (BGPFIBAdapter) ReconcileTableRoute(
	ctx context.Context,
	log *slog.Logger,
	route netstate.RouteSpec,
) error {
	return ReconcileTableRoute(ctx, log, route)
}

// DeleteTableRoute removes route via netlink.
//
// Core BGP orchestration invokes DeleteTableRoute when withdrawing learned
// routes from the target kernel routing table.
//
// Example:
//
//	Deleting an absent route returns nil once netlink confirms the table
//	no longer contains that entry.
func (BGPFIBAdapter) DeleteTableRoute(
	ctx context.Context,
	log *slog.Logger,
	route netstate.RouteSpec,
) error {
	return DeleteTableRoute(ctx, log, route)
}

// ListProtocolRoutes returns routes in tableID with protocol.
//
// Core BGP orchestration calls ListProtocolRoutes to inspect routes owned by
// one routing protocol in tableID.
//
// Example:
//
//	Querying table 254 with protocol 186 returns all BGP-owned IPv4 routes.
func (BGPFIBAdapter) ListProtocolRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]netstate.CurrentRoute, error) {
	return ListProtocolRoutes(ctx, log, family, tableID, protocol)
}

// ListTableRoutes returns all routes in tableID.
//
// Core BGP orchestration calls ListTableRoutes to inspect every route in the
// target kernel routing table.
//
// Example:
//
//	Querying table 254 returns all routes installed in that table.
func (BGPFIBAdapter) ListTableRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
) ([]netstate.CurrentRoute, error) {
	return ListTableRoutes(ctx, log, family, tableID)
}

// RouteMatch returns the kernel route forwarding target
// through dev, or found=false when no route matches.
//
// Core BGP orchestration calls RouteMatch to verify next-hop reachability.
//
// Example:
//
//	Matching an unreachable target returns found=false and a nil error.
func (BGPFIBAdapter) RouteMatch(
	ctx context.Context,
	log *slog.Logger,
	family string,
	target string,
	dev string,
) (netstate.CurrentRoute, bool, error) {
	return RouteMatch(ctx, log, family, target, dev)
}
