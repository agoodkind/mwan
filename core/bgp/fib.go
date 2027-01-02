package bgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"goodkind.io/mwan/core/netstate"
)

const (
	// RTTableMain is the Linux main routing table ID.
	RTTableMain = 254
	// RTProtKernel is the Linux RTPROT_KERNEL route protocol.
	RTProtKernel = 2
	// RTScopeUniverse is the Linux RT_SCOPE_UNIVERSE scope.
	RTScopeUniverse = 0
	// RTNUnicast is the Linux RTN_UNICAST route type.
	RTNUnicast = 1

	providerNextHopProtocol = 149
	providerNextHopMetric   = 2048
	defaultIPv6RouteMetric  = 1024

	listedDefaultRoute = "default"
	ipv4DefaultPrefix  = "0.0.0.0/0"
	ipv6DefaultPrefix  = "::/0"
	ipv4RouteFamily    = "inet"
	ipv6RouteFamily    = "inet6"
)

var (
	// ErrInvalidNextHop reports an invalid BGP path next hop.
	ErrInvalidNextHop = errors.New("BGP path has an invalid next hop")
	// ErrInvalidPathPrefix reports an invalid BGP path prefix.
	ErrInvalidPathPrefix = errors.New("invalid BGP path prefix")
	// ErrNextHopUnusable reports an off-link or recursive next hop.
	ErrNextHopUnusable = errors.New("next hop does not have an on-link route")
	// ErrRouteConflict reports a conflicting route in a kernel table.
	ErrRouteConflict = errors.New("route conflicts with an existing route")
)

// FIBConfig identifies kernel routing tables owned by a FIB.
type FIBConfig struct {
	Tables           []int
	InternalIface    string
	Metric           uint32
	Protocol         int
	ResolveNextHop   bool
	ProviderNextHops bool
}

// PathEvent carries an accepted best-path announcement or
// withdrawal received from a BGP peer.
type PathEvent struct {
	Peer      string
	Prefix    netip.Prefix
	NextHop   netip.Addr
	Withdrawn bool
}

// ProviderResolutionRoutes groups non-BGP kernel routes and
// advertised learned routes for recursive next-hop resolution.
type ProviderResolutionRoutes struct {
	Kernel  []netstate.CurrentRoute
	Learned []netstate.CurrentRoute
}

// ResolveProviderGateway resolves an IPv6 BGP next hop to an
// on-link gateway on iface while guarding against cycles.
//
// Callstack: bgp > fib > [ResolveProviderGateway]
//
// What it does:
//  1. ResolveProviderGateway follows kernel next-hop
//     chains on iface until an on-link gateway resolves.
//
// Example gateway:
//
//	"fe80::1%eth0"
func ResolveProviderGateway(
	nextHop netip.Addr,
	iface string,
	routes ProviderResolutionRoutes,
) (netip.Addr, bool) {
	seen := make(map[netip.Addr]bool)
	for gateway := nextHop.WithZone(""); gateway.Is6() && !seen[gateway]; {
		seen[gateway] = true

		var empty netstate.CurrentRoute
		covering, bits := nextHopRoute(gateway, iface, routes.Kernel, empty, 0)
		if !gateway.IsLinkLocalUnicast() {
			covering, bits = nextHopRoute(gateway, iface, routes.Learned, covering, bits)
		}

		if bits == 0 || covering.Dev != iface || covering.Type != RTNUnicast ||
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
	routes []netstate.CurrentRoute,
	selected netstate.CurrentRoute,
	bestBits int,
) (netstate.CurrentRoute, int) {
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

// EffectiveRouteMetric returns the kernel default
// metric for IPv6 when metric is zero.
//
// Callstack: bgp > [fib]
//
// Called by:
//
//	FIB.kernelMetric (fib.go)
//
// What it does:
//  1. Substitutes defaultIPv6RouteMetric when family
//     is inet6 and metric is zero.
//  2. Returns metric unchanged otherwise.
//
// Example:
//
//	An IPv6 route configured with metric 0 uses
//	Linux default metric 1024.
func EffectiveRouteMetric(family string, metric int) int {
	if family == ipv6RouteFamily && metric == 0 {
		return defaultIPv6RouteMetric
	}

	return metric
}

// PrefixFamily returns "inet" for IPv4 or "inet6" for IPv6.
//
// Callstack: bgp > fib > [PrefixFamily]
//
// What it does:
//  1. Inspects the prefix address family and maps it
//     to the route table family name.
//
// Example output for "2001:db8::/32":
//
//	"inet6"
func PrefixFamily(prefix netip.Prefix) string {
	if prefix.Addr().Is4() {
		return ipv4RouteFamily
	}

	return ipv6RouteFamily
}

// DefaultPrefix returns the CIDR default route for family.
//
// Callstack: bgp > fib > [DefaultPrefix]
//
// What it does:
//  1. DefaultPrefix maps "inet" and "inet6" to their
//     matching default CIDR prefix.
//
// Example output for "inet6":
//
//	"::/0"
func DefaultPrefix(family string) string {
	if family == ipv4RouteFamily {
		return ipv4DefaultPrefix
	}

	return ipv6DefaultPrefix
}

type desiredRoute struct {
	peer    string
	nextHop netip.Addr
	gateway string
}

type nextHopMatch struct {
	route netstate.CurrentRoute
	found bool
	err   error
}

// FIB reconciles accepted BGP paths into kernel routing tables
// through FIBWriter and optional RouteLookup ports.
type FIB struct {
	cfg     FIBConfig
	log     *slog.Logger
	writer  FIBWriter
	lookup  RouteLookup
	mu      sync.Mutex
	desired map[string]desiredRoute
	sweep   sync.Once
	armed   bool
}

// NewFIB builds a FIB backed by writer and optional lookup.
//
// Callstack: bgp > session > [NewFIB]
//
// What it does:
//  1. NewFIB clones table IDs, applies defaults, and
//     initializes desired and owned route maps.
//
// Example table ID list:
//
//	[]int{254}
func NewFIB(cfg FIBConfig, log *slog.Logger, writer FIBWriter, lookup RouteLookup) *FIB {
	if log == nil {
		log = slog.Default()
	}

	cfg.Tables = slices.Clone(cfg.Tables)
	if cfg.Protocol == 0 {
		cfg.Protocol = netstate.IBGPRouteProtocol
	}

	return &FIB{
		cfg:     cfg,
		log:     log,
		writer:  writer,
		lookup:  lookup,
		mu:      sync.Mutex{},
		desired: make(map[string]desiredRoute),
		sweep:   sync.Once{},
		armed:   false,
	}
}

// ArmSweep enables stale-route pruning in SweepStale.
//
// Callstack: bgp > session > [ArmSweep]
//
// What it does:
//  1. ArmSweep marks the FIB ready to remove owned
//     kernel routes absent from desired state.
//
// Example state:
//
//	true
func (f *FIB) ArmSweep() {
	f.sweep.Do(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.armed = true
	})
}

// Apply reconciles one best-path announcement or withdrawal.
//
// Callstack: bgp > session > [Apply]
//
// What it does:
//  1. Apply validates the event and installs or
//     withdraws the prefix across configured tables.
//
// Example event prefix:
//
//	"2001:db8::/32"
func (f *FIB) Apply(ctx context.Context, event PathEvent) error {
	prefix, err := pathPrefix(event.Prefix)
	if err != nil {
		return err
	}

	if !event.Withdrawn && !event.NextHop.IsValid() {
		f.log.WarnContext(ctx, "invalid BGP next hop", "prefix", prefix)

		return fmt.Errorf("%w: %s", ErrInvalidNextHop, prefix)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if event.Withdrawn {
		err := f.withdraw(ctx, event.Peer, prefix)
		if f.providerNextHops(prefix) {
			err = errors.Join(err, f.reconcileProviderPaths(ctx, netip.Prefix{}, false))
		}

		return err
	}

	previous := f.desired[prefix.String()]
	f.desired[prefix.String()] = desiredRoute{
		peer:    event.Peer,
		nextHop: event.NextHop,
		gateway: previous.gateway,
	}

	if f.providerNextHops(prefix) {
		return f.reconcileProviderPaths(ctx, prefix, false)
	}

	return f.installPrefix(ctx, prefix, event.NextHop)
}

// CoversConnected reports whether prefix matches or covers
// a kernel-connected route on the FIB interface.
//
// Callstack: bgp > speaker > [CoversConnected]
//
// What it does:
//  1. Lists kernel routes in the main table and returns
//     true when prefix covers any connected route on
//     InternalIface.
//
// Example:
//
//	A learned 192.0.2.0/29 matching connected eth0
//	returns true. The speaker skips installing it.
func (f *FIB) CoversConnected(ctx context.Context, prefix netip.Prefix) (bool, error) {
	masked, err := pathPrefix(prefix)
	if err != nil {
		return false, err
	}

	routes, err := f.writer.ListProtocolRoutes(
		ctx,
		f.log,
		PrefixFamily(masked),
		RTTableMain,
		RTProtKernel,
	)
	if err != nil {
		f.log.ErrorContext(
			ctx,
			"list main table kernel routes failed",
			"err",
			err,
			"prefix",
			masked,
		)

		return false, fmt.Errorf("list main table kernel routes: %w", err)
	}

	for _, route := range routes {
		if route.Dev != f.cfg.InternalIface {
			continue
		}

		connected, err := netip.ParsePrefix(route.Dest)
		if err != nil {
			continue
		}

		if masked.Bits() <= connected.Bits() && masked.Contains(connected.Addr()) {
			return true, nil
		}
	}

	return false, nil
}

// SweepStale removes kernel routes with FIB's protocol that
// are absent from desired state.
//
// Callstack: bgp > session > [SweepStale]
//
// What it does:
//  1. SweepStale removes kernel routes owned by this
//     FIB protocol when they are missing from desired.
//
// Example protocol number:
//
//	186
func (f *FIB) SweepStale(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.armed {
		return nil
	}

	var sweepErr error

	for _, tableID := range f.cfg.Tables {
		for _, family := range [...]string{ipv4RouteFamily, ipv6RouteFamily} {
			if err := f.sweepFamily(ctx, tableID, family); err != nil {
				sweepErr = errors.Join(sweepErr, err)
			}
		}
	}

	sweepErr = errors.Join(sweepErr, f.sweepNextHopDependencies(ctx))

	return sweepErr
}

// Installed returns sorted prefixes currently installed in
// owned kernel tables.
//
// Callstack: bgp > session > [Installed]
//
// What it does:
//  1. Installed lists all IPv6 prefixes currently
//     present in the configured kernel routing tables.
//
// Example prefix list:
//
//	[]netip.Prefix{}
func (f *FIB) Installed(ctx context.Context) ([]netip.Prefix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	counts, err := f.installedCounts(ctx)
	if err != nil {
		return nil, err
	}

	prefixes := make([]netip.Prefix, 0, len(counts))
	for destination := range counts {
		prefix, err := netip.ParsePrefix(destination)
		if err != nil {
			continue
		}

		prefixes = append(prefixes, prefix.Masked())
	}

	slices.SortFunc(prefixes, netip.Prefix.Compare)

	return prefixes, nil
}

// WithdrawExact deletes the exact prefix owned by peer.
//
// Callstack: bgp > session > [WithdrawExact]
//
// What it does:
//  1. WithdrawExact removes the prefix from desired
//     state and deletes it from kernel tables when owned
//     by peer.
//
// Example prefix:
//
//	"2001:db8::/48"
func (f *FIB) WithdrawExact(ctx context.Context, peer string, prefix netip.Prefix) error {
	masked, err := pathPrefix(prefix)
	if err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if selected, exists := f.desired[masked.String()]; exists && selected.peer != peer {
		return nil
	}

	delete(f.desired, masked.String())
	err = f.deletePrefix(ctx, peer, masked)
	if f.providerNextHops(masked) {
		err = errors.Join(err, f.reconcileProviderPaths(ctx, netip.Prefix{}, false))
	}

	return err
}

// WithdrawPeer removes every route originated by peer.
//
// Callstack: bgp > session > [WithdrawPeer]
//
// What it does:
//  1. WithdrawPeer deletes all desired and installed
//     routes that belong to peer.
//
// Example peer key:
//
//	"192.0.2.1"
func (f *FIB) WithdrawPeer(ctx context.Context, peer string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	var withdrawErr error
	removedProviderPath := false
	type removedDep struct {
		prefix  netip.Prefix
		gateway string
	}
	var removedDeps []removedDep

	for prefixText, desired := range f.desired {
		if desired.peer != peer {
			continue
		}

		prefix, err := netip.ParsePrefix(prefixText)
		if err != nil {
			continue
		}

		previous := desired.gateway
		delete(f.desired, prefixText)
		if err := f.deletePrefix(ctx, peer, prefix); err != nil {
			withdrawErr = errors.Join(withdrawErr, err)
		}

		if f.providerNextHops(prefix) {
			removedProviderPath = true
			if previous != "" {
				removedDeps = append(removedDeps, removedDep{prefix: prefix, gateway: previous})
			}
		}
	}

	for _, dep := range removedDeps {
		withdrawErr = errors.Join(
			withdrawErr,
			f.removeUnusedDependency(ctx, dep.prefix, dep.gateway),
		)
	}

	if removedProviderPath {
		withdrawErr = errors.Join(withdrawErr, f.reconcileProviderPaths(ctx, netip.Prefix{}, false))
	}

	return withdrawErr
}

// Refresh reconciles desired routes against kernel tables.
//
// Callstack: bgp > session > [Refresh]
//
// What it does:
//  1. Refresh reinstalls missing routes and updates
//     gateways when kernel next-hop resolution changed.
//
// Example route family:
//
//	"inet6"
func (f *FIB) Refresh(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.cfg.ProviderNextHops {
		return f.reconcileProviderPaths(ctx, netip.Prefix{}, true)
	}

	if !f.cfg.ResolveNextHop || len(f.desired) == 0 {
		return nil
	}

	installed, err := f.installedCounts(ctx)
	if err != nil {
		return err
	}

	matches := make(map[netip.Addr]nextHopMatch)
	var refreshErr error

	for key, desired := range f.desired {
		prefix, parseErr := netip.ParsePrefix(key)
		if parseErr != nil {
			continue
		}

		gateway, err := f.gateway(ctx, prefix, desired.nextHop, matches)
		if err != nil {
			refreshErr = errors.Join(refreshErr, err)

			continue
		}

		if gateway == desired.gateway && installed[key] == len(f.cfg.Tables) {
			continue
		}

		refreshErr = errors.Join(refreshErr, f.installGateway(ctx, prefix, gateway))
	}

	return refreshErr
}

func (f *FIB) providerNextHops(prefix netip.Prefix) bool {
	return f.cfg.ProviderNextHops && prefix.Addr().Is6()
}

func (f *FIB) kernelMetric(family string) int {
	return EffectiveRouteMetric(family, int(f.cfg.Metric))
}

func (f *FIB) sweepFamily(ctx context.Context, tableID int, family string) error {
	routes, err := f.writer.ListProtocolRoutes(ctx, f.log, family, tableID, f.cfg.Protocol)
	if err != nil {
		f.log.WarnContext(ctx, "list BGP routes for sweep failed", "table", tableID, "err", err)

		return fmt.Errorf("list table %d BGP routes: %w", tableID, err)
	}

	var sweepErr error

	for _, route := range routes {
		if route.Dev != f.cfg.InternalIface ||
			(f.cfg.ProviderNextHops && route.Metric != f.kernelMetric(family)) {
			continue
		}

		if route.Dest == listedDefaultRoute {
			route.Dest = DefaultPrefix(family)
		}

		if _, ok := f.desired[route.Dest]; ok {
			continue
		}

		if err := f.deleteRoute(ctx, "", tableID, family, route); err != nil {
			sweepErr = errors.Join(sweepErr, err)
		}
	}

	return sweepErr
}

func (f *FIB) installedCounts(ctx context.Context) (map[string]int, error) {
	counts := make(map[string]int)

	for _, tableID := range f.cfg.Tables {
		for _, family := range [...]string{ipv4RouteFamily, ipv6RouteFamily} {
			routes, err := f.writer.ListProtocolRoutes(ctx, f.log, family, tableID, f.cfg.Protocol)
			if err != nil {
				f.log.WarnContext(
					ctx,
					"list BGP routes for counts failed",
					"table",
					tableID,
					"err",
					err,
				)

				return nil, fmt.Errorf("list table %d BGP routes: %w", tableID, err)
			}

			for _, route := range routes {
				if route.Dev != f.cfg.InternalIface || route.Metric != f.kernelMetric(family) {
					continue
				}

				if route.Dest == listedDefaultRoute {
					route.Dest = DefaultPrefix(family)
				}

				counts[route.Dest]++
			}
		}
	}

	return counts, nil
}

func (f *FIB) withdraw(ctx context.Context, peer string, prefix netip.Prefix) error {
	var matched []netip.Prefix

	for desiredText, desired := range f.desired {
		if desired.peer != peer {
			continue
		}

		desiredPrefix, err := netip.ParsePrefix(desiredText)
		if err != nil {
			continue
		}

		if !prefix.Contains(desiredPrefix.Addr()) || desiredPrefix.Bits() < prefix.Bits() {
			continue
		}

		matched = append(matched, desiredPrefix)
	}

	if len(matched) == 0 {
		if selected, exists := f.desired[prefix.String()]; exists && selected.peer != peer {
			return nil
		}

		return f.deletePrefix(ctx, peer, prefix)
	}

	var withdrawErr error

	for _, matchedPrefix := range matched {
		delete(f.desired, matchedPrefix.String())
		if err := f.deletePrefix(ctx, peer, matchedPrefix); err != nil {
			withdrawErr = errors.Join(withdrawErr, err)
		}
	}

	return withdrawErr
}

func (f *FIB) gateway(
	ctx context.Context,
	prefix netip.Prefix,
	nextHop netip.Addr,
	matches map[netip.Addr]nextHopMatch,
) (string, error) {
	if !f.cfg.ResolveNextHop || f.lookup == nil {
		return nextHop.String(), nil
	}

	match, cached := matches[nextHop]
	if !cached {
		match.route, match.found, match.err = f.lookup.RouteMatch(
			ctx,
			f.log,
			PrefixFamily(prefix),
			nextHop.String(),
			f.cfg.InternalIface,
		)
		matches[nextHop] = match
	}

	if match.err != nil {
		f.log.WarnContext(ctx, "resolve BGP next hop failed", "next_hop", nextHop, "err", match.err)

		return "", fmt.Errorf("resolve BGP next hop %s: %w", nextHop, match.err)
	}

	if !match.found || match.route.Via == "" {
		return nextHop.String(), nil
	}

	return match.route.Via, nil
}

func (f *FIB) installPrefix(
	ctx context.Context,
	prefix netip.Prefix,
	nextHop netip.Addr,
) error {
	gateway, err := f.gateway(ctx, prefix, nextHop, make(map[netip.Addr]nextHopMatch))
	if err != nil {
		return err
	}

	return f.installGateway(ctx, prefix, gateway)
}

func (f *FIB) installGateway(
	ctx context.Context,
	prefix netip.Prefix,
	gateway string,
) error {
	var installErr error

	for _, tableID := range f.cfg.Tables {
		route := f.route(prefix, tableID)
		route.Via = gateway
		if f.providerNextHops(prefix) {
			if err := f.reconcileProviderPath(ctx, route); err != nil {
				installErr = errors.Join(installErr, err)
			}

			continue
		}

		if err := f.writer.ReconcileTableRoute(ctx, f.log, route); err != nil {
			installErr = errors.Join(
				installErr,
				fmt.Errorf("install table %d route %s: %w", tableID, prefix, err),
			)
		}
	}

	if desired, known := f.desired[prefix.String()]; known && installErr == nil {
		desired.gateway = gateway
		f.desired[prefix.String()] = desired
	}

	return installErr
}

func (f *FIB) deletePrefix(ctx context.Context, peer string, prefix netip.Prefix) error {
	var deleteErr error

	for _, tableID := range f.cfg.Tables {
		route := f.route(prefix, tableID)
		current := netstate.CurrentRoute{
			Family:   route.Family,
			Dest:     route.Dest,
			Via:      route.Via,
			Dev:      route.Dev,
			TableID:  route.TableID,
			Protocol: route.Protocol,
			Metric:   f.kernelMetric(route.Family),
			Scope:    0,
			Type:     0,
			NextHops: nil,
		}
		if err := f.deleteRoute(ctx, peer, tableID, route.Family, current); err != nil {
			deleteErr = errors.Join(deleteErr, err)
		}
	}

	return deleteErr
}

func (f *FIB) deleteRoute(
	ctx context.Context,
	peer string,
	tableID int,
	family string,
	current netstate.CurrentRoute,
) error {
	route := netstate.RouteSpec{
		Family:   family,
		Dest:     current.Dest,
		Via:      current.Via,
		Dev:      current.Dev,
		TableID:  tableID,
		Metric:   current.Metric,
		Protocol: f.cfg.Protocol,
	}
	if err := f.writer.DeleteTableRoute(ctx, f.log, route); err != nil {
		f.log.ErrorContext(
			ctx,
			"delete BGP FIB route failed",
			"err",
			err,
			"peer",
			peer,
			"route",
			route,
		)

		return fmt.Errorf("delete table %d route %s: %w", tableID, route.Dest, err)
	}

	return nil
}

func (f *FIB) route(prefix netip.Prefix, tableID int) netstate.RouteSpec {
	return netstate.RouteSpec{
		Family:   PrefixFamily(prefix),
		Dest:     prefix.String(),
		Via:      "",
		Dev:      f.cfg.InternalIface,
		TableID:  tableID,
		Metric:   int(f.cfg.Metric),
		Protocol: f.cfg.Protocol,
	}
}

func (f *FIB) reconcileProviderPaths(
	ctx context.Context,
	updated netip.Prefix,
	repair bool,
) error {
	current, err := f.writer.ListTableRoutes(ctx, f.log, ipv6RouteFamily, RTTableMain)
	if err != nil {
		f.log.WarnContext(ctx, "list routes for BGP next-hop resolution failed", "err", err)

		return fmt.Errorf("list routes for BGP next-hop resolution: %w", err)
	}

	metric := f.kernelMetric(ipv6RouteFamily)
	resRoutes := ProviderResolutionRoutes{
		Kernel:  make([]netstate.CurrentRoute, 0, len(current)),
		Learned: make([]netstate.CurrentRoute, 0, len(f.desired)),
	}

	for _, route := range current {
		if route.Protocol == f.cfg.Protocol && route.Dev == f.cfg.InternalIface &&
			route.Metric == metric {
			continue
		}

		resRoutes.Kernel = append(resRoutes.Kernel, route)
	}

	for destination, path := range f.desired {
		if !path.nextHop.Is6() {
			continue
		}

		resRoutes.Learned = append(
			resRoutes.Learned,
			netstate.CurrentRoute{
				Family:   ipv6RouteFamily,
				Dest:     destination,
				Via:      path.nextHop.WithZone("").String(),
				Dev:      f.cfg.InternalIface,
				TableID:  RTTableMain,
				Protocol: f.cfg.Protocol,
				Metric:   metric,
				Scope:    RTScopeUniverse,
				Type:     RTNUnicast,
				NextHops: nil,
			},
		)
	}

	var refreshErr error

	for key, path := range f.desired {
		prefix, err := netip.ParsePrefix(key)
		if err != nil || !f.providerNextHops(prefix) {
			continue
		}

		gateway, found := ResolveProviderGateway(path.nextHop, f.cfg.InternalIface, resRoutes)
		unchanged := (found && gateway.String() == path.gateway) || (!found && path.gateway == "")
		checkInstalled := repair || prefix == updated
		if unchanged && !checkInstalled {
			continue
		}

		if !found {
			if checkInstalled {
				refreshErr = errors.Join(
					refreshErr,
					fmt.Errorf(
						"BGP next hop %s on %s: %w",
						path.nextHop,
						f.cfg.InternalIface,
						ErrNextHopUnusable,
					),
				)
			}
		}

		refreshErr = errors.Join(refreshErr, f.installProviderPath(ctx, prefix, gateway))
	}

	return refreshErr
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
			f.log.WarnContext(ctx, "remove failed BGP path", "prefix", prefix, "err", removeErr)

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

func (f *FIB) reconcileProviderPath(ctx context.Context, path netstate.RouteSpec) error {
	current, err := f.writer.ListTableRoutes(ctx, f.log, path.Family, path.TableID)
	if err != nil {
		f.log.WarnContext(ctx, "read BGP provider routes failed", "table", path.TableID, "err", err)

		return fmt.Errorf("read BGP provider table %d: %w", path.TableID, err)
	}

	if path.TableID != RTTableMain {
		gateway, err := netip.ParseAddr(path.Via)
		if err != nil {
			f.log.WarnContext(
				ctx,
				"parse resolved BGP gateway failed",
				"gateway",
				path.Via,
				"err",
				err,
			)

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
	want netstate.RouteSpec,
	current []netstate.CurrentRoute,
) error {
	for _, route := range current {
		if route.Dest != want.Dest || route.Metric != want.Metric {
			continue
		}

		if route.Dev != want.Dev || route.Protocol != want.Protocol {
			if route.Dev == want.Dev && route.Via == want.Via && route.Type == RTNUnicast {
				return nil
			}

			f.log.WarnContext(ctx, "BGP route conflicts with an existing route", "route", want)

			return ErrRouteConflict
		}

		if route.Via == want.Via {
			return nil
		}
	}

	if err := f.writer.ReconcileTableRoute(ctx, f.log, want); err != nil {
		f.log.WarnContext(ctx, "install route failed", "route", want, "err", err)

		return fmt.Errorf("install route %s in table %d: %w", want.Dest, want.TableID, err)
	}

	return nil
}

func (f *FIB) nextHopDependency(gateway netip.Addr, table int) netstate.RouteSpec {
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
		f.log.WarnContext(ctx, "parse former BGP gateway failed", "gateway", previous, "err", err)

		return fmt.Errorf("parse former BGP gateway: %w", err)
	}

	var deleteErr error

	for _, table := range f.cfg.Tables {
		if table == RTTableMain {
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
		if table == RTTableMain {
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
	routes, err := f.writer.ListProtocolRoutes(ctx, f.log, ipv6RouteFamily, table, f.cfg.Protocol)
	if err != nil {
		f.log.WarnContext(ctx, "read installed BGP next hops failed", "table", table, "err", err)

		return nil, fmt.Errorf("read installed BGP next hops in table %d: %w", table, err)
	}

	gateways := make(map[string]bool)

	for _, route := range routes {
		if route.Dev == f.cfg.InternalIface && route.Via != "" {
			gateways[route.Via] = true
		}
	}

	return gateways, nil
}

func pathPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if !prefix.IsValid() {
		slog.Warn("invalid BGP path prefix", "prefix", prefix)

		return netip.Prefix{}, fmt.Errorf("%w: %s", ErrInvalidPathPrefix, prefix)
	}

	return prefix.Masked(), nil
}
