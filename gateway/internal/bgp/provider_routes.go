package bgp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/internal/netif"
)

const (
	providerNextHopProtocol = 149
	providerNextHopMetric   = 2048
	defaultIPv6RouteMetric  = 1024
)

var (
	errNextHopUnusable = errors.New("next hop does not have an on-link route")
	errRouteConflict   = errors.New("route conflicts with an existing route")
)

func (f *FIB) providerNextHops(prefix netip.Prefix) bool {
	return f.cfg.ProviderNextHops && prefix.Addr().Is6()
}

func (f *FIB) kernelMetric(family string) int {
	return effectiveRouteMetric(family, int(f.cfg.Metric))
}

func effectiveRouteMetric(family string, metric int) int {
	if family == ipv6RouteFamily && metric == 0 {
		return defaultIPv6RouteMetric
	}

	return metric
}

func (f *FIB) protectedMainRoute(table int, family, destination string, metric int) bool {
	if table != unix.RT_TABLE_MAIN {
		return false
	}

	// The address reconciler uses the same protocol number as BGP.
	for _, route := range f.cfg.ProtectedMainRoutes {
		if route.Destination.String() == destination &&
			effectiveRouteMetric(family, int(route.Metric)) == metric {
			return true
		}
	}

	return false
}

type providerResolutionRoutes struct {
	kernel  []netif.CurrentRoute
	learned []netif.CurrentRoute
}

func (f *FIB) providerResolutionRoutes(ctx context.Context) (providerResolutionRoutes, error) {
	current, err := f.writer.ListTableRoutes(ctx, f.log, ipv6RouteFamily, unix.RT_TABLE_MAIN)
	if err != nil {
		f.log.WarnContext(ctx, "list routes for BGP next-hop resolution", "error", err)

		return providerResolutionRoutes{}, fmt.Errorf(
			"list routes for BGP next-hop resolution: %w",
			err,
		)
	}

	routes := providerResolutionRoutes{
		kernel:  make([]netif.CurrentRoute, 0, len(current)),
		learned: make([]netif.CurrentRoute, 0, len(f.desired)),
	}
	metric := f.kernelMetric(ipv6RouteFamily)

	for _, route := range current {
		// An old learned route cannot prove its own next hop is usable.
		if route.Protocol == unix.RTPROT_BGP && route.Dev == f.cfg.InternalIface &&
			route.Metric == metric &&
			!f.protectedMainRoute(unix.RT_TABLE_MAIN, ipv6RouteFamily, route.Dest, route.Metric) {
			continue
		}

		routes.kernel = append(routes.kernel, route)
	}

	// Resolve accepted prefixes using their advertised next hops. The kernel
	// stores the final on-link gateway, which can hide a recursive cycle.
	for destination, path := range f.desired {
		if !path.nextHop.Is6() ||
			f.protectedMainRoute(unix.RT_TABLE_MAIN, ipv6RouteFamily, destination, metric) {
			continue
		}

		routes.learned = append(
			routes.learned,
			netif.CurrentRoute{
				Family:   ipv6RouteFamily,
				Dest:     destination,
				Via:      path.nextHop.WithZone("").String(),
				Dev:      f.cfg.InternalIface,
				TableID:  unix.RT_TABLE_MAIN,
				Protocol: unix.RTPROT_BGP,
				Metric:   metric,
				Scope:    unix.RT_SCOPE_UNIVERSE,
				Type:     unix.RTN_UNICAST,
				NextHops: nil,
			},
		)
	}

	return routes, nil
}

func resolveProviderGateway(
	nextHop netip.Addr,
	iface string,
	routes providerResolutionRoutes,
) (netip.Addr, bool) {
	seen := make(map[netip.Addr]bool)
	for gateway := nextHop.WithZone(""); gateway.Is6() && !seen[gateway]; {
		seen[gateway] = true

		var empty netif.CurrentRoute
		covering, bits := nextHopRoute(gateway, iface, routes.kernel, empty, 0)
		if !gateway.IsLinkLocalUnicast() {
			covering, bits = nextHopRoute(gateway, iface, routes.learned, covering, bits)
		}

		if bits == 0 || covering.Dev != iface || covering.Type != unix.RTN_UNICAST ||
			len(covering.NextHops) > 1 {
			break
		}

		if covering.Via == "" {
			return gateway, true
		}

		gateway, _ = netip.ParseAddr(covering.Via)
	}

	return netip.Addr{}, false
}

func nextHopRoute(
	target netip.Addr,
	iface string,
	routes []netif.CurrentRoute,
	selected netif.CurrentRoute,
	bestBits int,
) (netif.CurrentRoute, int) {
	for _, route := range routes {
		if target.IsLinkLocalUnicast() && route.Dev != iface {
			continue
		}

		prefix, err := netip.ParsePrefix(route.Dest)
		if err != nil || prefix.Bits() == 0 || !prefix.Contains(target) {
			continue
		}

		if prefix.Bits() > bestBits ||
			(prefix.Bits() == bestBits && route.Metric < selected.Metric) {
			bestBits = prefix.Bits()
			selected = route
		}
	}

	return selected, bestBits
}

func (f *FIB) installProviderPath(
	ctx context.Context,
	prefix netip.Prefix,
	gateway netip.Addr,
) error {
	desired := f.desired[prefix.String()]

	var err error
	if gateway.IsValid() {
		err = f.installGateway(ctx, prefix, gateway.String())
	}

	if err != nil || !gateway.IsValid() {
		if removeErr := f.deletePrefix(ctx, desired.peer, prefix); removeErr != nil {
			f.log.WarnContext(ctx, "remove failed BGP path", "prefix", prefix, "error", removeErr)

			return errors.Join(err, removeErr)
		}
	}

	previous := desired.gateway
	desired.gateway = ""
	if err == nil && gateway.IsValid() {
		desired.gateway = gateway.String()
	}

	f.desired[prefix.String()] = desired

	if previous != desired.gateway {
		err = errors.Join(err, f.removeUnusedDependency(ctx, prefix, previous))
	}

	if err != nil && gateway.IsValid() && gateway.String() != previous {
		err = errors.Join(err, f.removeUnusedDependency(ctx, prefix, gateway.String()))
	}

	return err
}

func (f *FIB) reconcileProviderPath(ctx context.Context, path netif.RouteSpec) error {
	current, err := f.writer.ListTableRoutes(ctx, f.log, path.Family, path.TableID)
	if err != nil {
		f.log.WarnContext(ctx, "read BGP provider routes", "table", path.TableID, "error", err)

		return fmt.Errorf("read BGP provider table %d: %w", path.TableID, err)
	}

	if path.TableID != unix.RT_TABLE_MAIN {
		gateway, err := netip.ParseAddr(path.Via)
		if err != nil {
			f.log.WarnContext(ctx, "parse resolved BGP gateway", "gateway", path.Via, "error", err)

			return fmt.Errorf("parse resolved BGP gateway: %w", err)
		}

		dependency := f.nextHopDependency(gateway, path.TableID)
		if err := f.reconcileProviderRoute(ctx, dependency, current); err != nil {
			return err
		}
	}

	return f.reconcileProviderRoute(ctx, path, current)
}

func (f *FIB) reconcileProviderRoute(
	ctx context.Context,
	want netif.RouteSpec,
	current []netif.CurrentRoute,
) error {
	if f.protectedMainRoute(want.TableID, want.Family, want.Dest, want.Metric) {
		f.log.WarnContext(ctx, "BGP route conflicts with a configured route", "route", want)

		return errRouteConflict
	}

	for _, route := range current {
		if route.Dest != want.Dest || route.Metric != want.Metric {
			continue
		}

		if route.Dev != want.Dev || route.Protocol != want.Protocol {
			if route.Dev == want.Dev && route.Via == want.Via && route.Type == unix.RTN_UNICAST {
				return nil
			}

			f.log.WarnContext(ctx, "BGP route conflicts with an existing route", "route", want)

			return errRouteConflict
		}

		if route.Via == want.Via {
			return nil
		}
	}

	if err := f.writer.ReconcileTableRoute(ctx, f.log, want); err != nil {
		f.log.WarnContext(ctx, "install route", "route", want, "error", err)

		return fmt.Errorf("install route %s in table %d: %w", want.Dest, want.TableID, err)
	}

	return nil
}

func (f *FIB) nextHopDependency(gateway netip.Addr, table int) netif.RouteSpec {
	route := f.route(netip.PrefixFrom(gateway, gateway.BitLen()), table)
	route.Metric = providerNextHopMetric
	route.Protocol = providerNextHopProtocol

	return route
}

func (f *FIB) dependencyInUse(gateway string) bool {
	for _, route := range f.desired {
		if route.gateway == gateway {
			return true
		}
	}

	return false
}

func (f *FIB) removeUnusedDependency(
	ctx context.Context,
	prefix netip.Prefix,
	previous string,
) error {
	if !f.providerNextHops(prefix) || previous == "" || f.dependencyInUse(previous) {
		return nil
	}

	address, err := netip.ParseAddr(previous)
	if err != nil {
		f.log.WarnContext(ctx, "parse former BGP gateway", "gateway", previous, "error", err)

		return fmt.Errorf("parse former BGP gateway: %w", err)
	}

	var deleteErr error

	for _, table := range f.cfg.Tables {
		if table == unix.RT_TABLE_MAIN {
			continue
		}

		inUse, err := f.installedDependencies(ctx, table)
		if err != nil {
			deleteErr = errors.Join(deleteErr, err)

			continue
		}

		if !inUse[previous] {
			deleteErr = errors.Join(
				deleteErr,
				f.writer.DeleteTableRoute(ctx, f.log, f.nextHopDependency(address, table)),
			)
		}
	}

	return deleteErr
}

func (f *FIB) sweepNextHopDependencies(ctx context.Context) error {
	if !f.cfg.ProviderNextHops {
		return nil
	}

	var sweepErr error

	for _, table := range f.cfg.Tables {
		if table == unix.RT_TABLE_MAIN {
			continue
		}

		inUse, err := f.installedDependencies(ctx, table)
		if err != nil {
			sweepErr = errors.Join(sweepErr, err)

			continue
		}

		routes, err := f.writer.ListProtocolRoutes(
			ctx,
			f.log,
			ipv6RouteFamily,
			table,
			providerNextHopProtocol,
		)
		if err != nil {
			sweepErr = errors.Join(sweepErr, err)

			continue
		}

		for _, route := range routes {
			prefix, err := netip.ParsePrefix(route.Dest)
			if err != nil || route.Dev != f.cfg.InternalIface || route.Via != "" ||
				route.Metric != providerNextHopMetric || prefix.Bits() != prefix.Addr().BitLen() ||
				inUse[prefix.Addr().String()] || f.dependencyInUse(prefix.Addr().String()) {
				continue
			}

			sweepErr = errors.Join(
				sweepErr,
				f.writer.DeleteTableRoute(ctx, f.log, f.nextHopDependency(prefix.Addr(), table)),
			)
		}
	}

	return sweepErr
}

func (f *FIB) installedDependencies(ctx context.Context, table int) (map[string]bool, error) {
	routes, err := f.writer.ListProtocolRoutes(ctx, f.log, ipv6RouteFamily, table, unix.RTPROT_BGP)
	if err != nil {
		f.log.WarnContext(ctx, "read installed BGP next hops", "table", table, "error", err)

		return nil, fmt.Errorf("read installed BGP next hops in table %d: %w", table, err)
	}

	// Another peer may still be replaying an installed path during graceful restart.
	gateways := make(map[string]bool)

	for _, route := range routes {
		if route.Dev == f.cfg.InternalIface && route.Via != "" {
			gateways[route.Via] = true
		}
	}

	return gateways, nil
}

func (f *FIB) refreshProviderPaths(ctx context.Context) error {
	return f.reconcileProviderPaths(ctx, netip.Prefix{}, true)
}

func (f *FIB) reconcileProviderPaths(
	ctx context.Context,
	updated netip.Prefix,
	repair bool,
) error {
	routes, err := f.providerResolutionRoutes(ctx)
	if err != nil {
		return err
	}

	var refreshErr error

	for key, path := range f.desired {
		prefix, err := netip.ParsePrefix(key)
		if err != nil || !f.providerNextHops(prefix) {
			continue
		}

		gateway, found := resolveProviderGateway(path.nextHop, f.cfg.InternalIface, routes)
		unchanged := (found && gateway.String() == path.gateway) || (!found && path.gateway == "")
		checkInstalled := repair || prefix == updated
		if unchanged && !checkInstalled {
			continue
		}

		if !found {
			f.log.WarnContext(
				ctx,
				"resolve BGP next hop",
				"prefix",
				prefix,
				"next_hop",
				path.nextHop,
				"interface",
				f.cfg.InternalIface,
			)
			if checkInstalled {
				refreshErr = errors.Join(
					refreshErr,
					fmt.Errorf(
						"BGP next hop %s on %s: %w",
						path.nextHop,
						f.cfg.InternalIface,
						errNextHopUnusable,
					),
				)
			}
		}

		refreshErr = errors.Join(refreshErr, f.installProviderPath(ctx, prefix, gateway))
	}

	return refreshErr
}
