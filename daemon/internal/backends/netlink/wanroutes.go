//go:build linux

package netlink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	vnetlink "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/daemon/internal/netif"
)

// RoutingBackend implements core/kernel/wanroutes.RoutingBackend using
// Linux netlink policy rules and routing tables.
type RoutingBackend struct{}

// NewRoutingBackend returns a Linux netlink-backed RoutingBackend.
//
// Callstack: start > runtime > [netlink] > wanroutes
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Returns a RoutingBackend backed by netif and vishvananda/netlink.
//
// Example:
//
//	Input:  none
//	Output: RoutingBackend value
func NewRoutingBackend() RoutingBackend {
	return RoutingBackend{}
}

// StartRuleMonitor starts watching Linux FIB policy rule changes.
//
// Callstack: wanroutes > [netlink] > fib_rule_watch
//
// Called by:
//
//	core/kernel/wanroutes Init.
//
// What it does:
//  1. Subscribes to Linux FIB rule netlink notifications.
//
// Example:
//
//	Input:  callback onEvent
//	Output: nil error once monitor goroutine starts
func (RoutingBackend) StartRuleMonitor(
	ctx context.Context,
	log *slog.Logger,
	onEvent func(netstate.RuleEvent),
) error {
	if err := netif.StartRuleMonitor(ctx, log, onEvent); err != nil {
		log.WarnContext(ctx, "netlink: start rule monitor failed", "err", err)

		return fmt.Errorf("start rule monitor: %w", err)
	}

	return nil
}

// ReconcileRules reconciles policy rules across configured priorities.
//
// Callstack: wanroutes > [netlink] > rules
//
// Called by:
//
//	core/kernel/wanroutes Reconcile.
//
// What it does:
//  1. Writes each desired policy rule via netif.ReconcileRules.
//
// Example:
//
//	Input:  []DesiredRule{{Family: "inet", Priority: 100, Table: 100}}
//	Output: nil error after kernel policy rule sync
func (RoutingBackend) ReconcileRules(
	ctx context.Context,
	log *slog.Logger,
	rules []netstate.DesiredRule,
) error {
	if err := netif.ReconcileRules(ctx, log, rules); err != nil {
		log.WarnContext(ctx, "netlink: reconcile rules failed", "err", err)

		return fmt.Errorf("reconcile rules: %w", err)
	}

	return nil
}

// ReconcileRulesAtPriority reconciles rules at one family and priority slot.
//
// Callstack: wanroutes > [netlink] > rules
//
// Called by:
//
//	core/kernel/wanroutes fallback rule reconciliation.
//
// What it does:
//  1. Replaces all rules at family and priority with rules.
//
// Example:
//
//	Input:  family="inet", priority=50, rules=[...]
//	Output: nil error after slot update
func (RoutingBackend) ReconcileRulesAtPriority(
	ctx context.Context,
	log *slog.Logger,
	family string,
	priority int,
	rules []netstate.DesiredRule,
) error {
	if err := netif.ReconcileRulesAtPriority(ctx, log, family, priority, rules); err != nil {
		log.WarnContext(
			ctx,
			"netlink: reconcile priority rules failed",
			"family",
			family,
			"priority",
			priority,
			"err",
			err,
		)

		return fmt.Errorf("reconcile rules family=%s priority=%d: %w", family, priority, err)
	}

	return nil
}

// RemoveRuleAtPriority removes any rule at one family and priority slot.
//
// Callstack: wanroutes > [netlink] > rules
//
// Called by:
//
//	core/kernel/wanroutes disabled slot cleanup.
//
// What it does:
//  1. Deletes every policy rule at family and priority.
//
// Example:
//
//	Input:  family="inet", priority=50
//	Output: nil error after slot removal
func (RoutingBackend) RemoveRuleAtPriority(
	ctx context.Context,
	log *slog.Logger,
	family string,
	priority int,
) error {
	if err := netif.RemoveRuleAtPriority(ctx, log, family, priority); err != nil {
		log.WarnContext(
			ctx,
			"netlink: remove rule failed",
			"family",
			family,
			"priority",
			priority,
			"err",
			err,
		)

		return fmt.Errorf("remove rule family=%s priority=%d: %w", family, priority, err)
	}

	return nil
}

// ReconcileTableDefault reconciles the default route in one routing table.
//
// Callstack: wanroutes > [netlink] > netif
//
// Called by:
//
//	core/kernel/wanroutes provider table reconciliation.
//
// What it does:
//  1. Replaces or removes the default route in want.TableID.
//
// Example:
//
//	Input:  RouteSpec{Family: "inet", TableID: 100, Via: "198.51.100.1"}
//	Output: nil error after default route update
func (RoutingBackend) ReconcileTableDefault(
	ctx context.Context,
	log *slog.Logger,
	want netstate.RouteSpec,
) error {
	if err := netif.ReconcileTableDefault(ctx, log, want); err != nil {
		log.WarnContext(
			ctx,
			"netlink: reconcile table default failed",
			"table",
			want.TableID,
			"err",
			err,
		)

		return fmt.Errorf("reconcile table %d default: %w", want.TableID, err)
	}

	return nil
}

// SetTableRoute installs or deletes one route in a routing table.
//
// Callstack: wanroutes > [netlink] > routes
//
// Called by:
//
//	core/kernel/wanroutes connected and BGP route sync.
//
// What it does:
//  1. Installs want when present is true, or deletes want otherwise.
//
// Example:
//
//	Installing 10.0.0.0/24 into table 100 adds the connected route;
//	removing it deletes that route from table 100.
func (RoutingBackend) SetTableRoute(
	ctx context.Context,
	log *slog.Logger,
	want netstate.RouteSpec,
	present bool,
) error {
	if present {
		if err := netif.ReconcileTableRoute(ctx, log, want); err != nil {
			log.WarnContext(
				ctx,
				"netlink: reconcile table route failed",
				"table",
				want.TableID,
				"dest",
				want.Dest,
				"err",
				err,
			)

			return fmt.Errorf("reconcile table %d route %s: %w", want.TableID, want.Dest, err)
		}

		return nil
	}

	if err := netif.DeleteTableRoute(ctx, log, want); err != nil {
		log.WarnContext(
			ctx,
			"netlink: delete table route failed",
			"table",
			want.TableID,
			"dest",
			want.Dest,
			"err",
			err,
		)

		return fmt.Errorf("delete table %d route %s: %w", want.TableID, want.Dest, err)
	}

	return nil
}

// ListRoutes lists routes in one family and table ID.
//
// Callstack: wanroutes > [netlink] > routes
//
// Called by:
//
//	core/kernel/wanroutes table and BGP route inspection.
//
// What it does:
//  1. Lists all routes in tableID, or filters by protocol when non-zero.
//
// Example:
//
//	Input:  family="inet6", tableID=100, protocol=0
//	Output: []CurrentRoute{{Dest: "::/0", Via: "fe80::1"}}
func (RoutingBackend) ListRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]netstate.CurrentRoute, error) {
	if protocol != 0 {
		routes, err := netif.ListProtocolRoutes(ctx, log, family, tableID, protocol)
		if err != nil {
			log.WarnContext(
				ctx,
				"netlink: list protocol routes failed",
				"table",
				tableID,
				"protocol",
				protocol,
				"err",
				err,
			)

			return nil, fmt.Errorf("list table %d protocol %d routes: %w", tableID, protocol, err)
		}

		return routes, nil
	}

	routes, err := netif.ListTableRoutes(ctx, log, family, tableID)
	if err != nil {
		log.WarnContext(ctx, "netlink: list table routes failed", "table", tableID, "err", err)

		return nil, fmt.Errorf("list table %d routes: %w", tableID, err)
	}

	return routes, nil
}

// ListConnectedRoutes lists connected routes on the given interfaces.
//
// Callstack: wanroutes > internal_connected > [netlink]
//
// Called by:
//
//	core/kernel/wanroutes internal connected route sync.
//
// What it does:
//  1. Lists directly connected routes for family across ifaces.
//
// Example:
//
//	family "inet", ifaces ["lan0"] -> map[10.0.0.0/24]CurrentRoute
func (RoutingBackend) ListConnectedRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	ifaces []string,
) (map[netip.Prefix]netstate.CurrentRoute, error) {
	routes, err := netif.ListConnectedRoutes(ctx, log, family, ifaces)
	if err != nil {
		log.WarnContext(ctx, "netlink: list connected routes failed", "family", family, "err", err)

		return nil, fmt.Errorf("list connected %s routes: %w", family, err)
	}

	return routes, nil
}

// IfaceDefaultGateway resolves the active default gateway for one interface.
//
// Callstack: wanroutes > [netlink] > routes
//
// Called by:
//
//	core/kernel/wanroutes gateway discovery.
//
// What it does:
//  1. Reads the active default gateway for family on iface.
//
// Example:
//
//	Input:  family="inet", iface="enwan0"
//	Output: gateway="198.51.100.1", linkNotFound=false
func (RoutingBackend) IfaceDefaultGateway(
	family string,
	iface string,
) (string, bool, error) {
	gateway, err := netif.IfaceDefaultGateway(family, iface)
	if _, absent := errors.AsType[vnetlink.LinkNotFoundError](err); absent {
		return "", true, fmt.Errorf("gateway for %s on %s: %w", family, iface, err)
	}

	if err != nil {
		slog.Warn(
			"netlink: default gateway lookup failed",
			"family",
			family,
			"iface",
			iface,
			"err",
			err,
		)

		return "", false, fmt.Errorf("gateway for %s on %s: %w", family, iface, err)
	}

	return gateway, false, nil
}

// SetUnreachableRoutes installs or removes unreachable cover routes in tableID.
//
// Callstack: wanroutes > provider_bgp > [netlink]
//
// Called by:
//
//	core/kernel/wanroutes BGP provider table reconciliation.
//
// What it does:
//  1. Replaces or removes unreachable half-space routes in tableID.
//
// Example:
//
//	Input:  tableID=100, halves=["::/1", "8000::/1"], wanted=true
//	Output: nil error after unreachable cover routes install
func (RoutingBackend) SetUnreachableRoutes(
	ctx context.Context,
	log *slog.Logger,
	tableID int,
	metric int,
	protocol int,
	halves []string,
	wanted bool,
) error {
	for _, half := range halves {
		_, destination, err := net.ParseCIDR(half)
		if err != nil {
			log.WarnContext(
				ctx,
				"wan.routes: unreachable route prefix invalid",
				"dest",
				half,
				"err",
				err,
			)

			return fmt.Errorf("parse unreachable prefix %s: %w", half, err)
		}

		route := &vnetlink.Route{
			Dst:      destination,
			Table:    tableID,
			Type:     unix.RTN_UNREACHABLE,
			Priority: metric,
			Protocol: vnetlink.RouteProtocol(protocol),
		}
		if wanted {
			err = vnetlink.RouteReplace(route)
		} else {
			err = vnetlink.RouteDel(route)
			if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
				err = nil
			}
		}

		if err != nil {
			log.WarnContext(
				ctx,
				"wan.routes: unreachable route write failed",
				"dest",
				half,
				"wanted",
				wanted,
				"err",
				err,
			)

			return fmt.Errorf("set unreachable route %s wanted=%t: %w", half, wanted, err)
		}
	}

	return nil
}
