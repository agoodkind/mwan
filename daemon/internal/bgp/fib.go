package bgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/netif"
)

// FIBConfig identifies the kernel routing tables owned by the BGP installer.
// Use different metrics for installers that share a table because a kernel
// route replacement identifies an IPv6 route by destination and metric. A zero
// Metric selects the kernel default metric. ResolveNextHop installs the gateway
// of the kernel route to a BGP next hop that is not on a connected network.
type FIBConfig struct {
	Tables              []int
	InternalIface       string
	Metric              uint32
	ResolveNextHop      bool
	ProviderNextHops    bool
	ProtectedMainRoutes []netif.OwnedRoute
}

// PathEvent is the accepted best-path change received from a BGP peer.
type PathEvent struct {
	Peer      string
	Prefix    netip.Prefix
	NextHop   netip.Addr
	Withdrawn bool
}

var (
	errInvalidNextHop    = errors.New("BGP path has an invalid next hop")
	errInvalidPathPrefix = errors.New("invalid BGP path prefix")
)

// RouteWriter reconciles, deletes, and lists kernel routes for a BGP FIB.
type RouteWriter interface {
	ReconcileTableRoute(ctx context.Context, log *slog.Logger, route netif.RouteSpec) error
	DeleteTableRoute(ctx context.Context, log *slog.Logger, route netif.RouteSpec) error
	ListProtocolRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		tableID int,
		protocol int,
	) ([]netif.CurrentRoute, error)
	ListTableRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		tableID int,
	) ([]netif.CurrentRoute, error)
}

type netifRouteWriter struct{}

func (netifRouteWriter) ListTableRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	table int,
) ([]netif.CurrentRoute, error) {
	routes, err := netif.ListTableRoutes(ctx, log, family, table)
	if err != nil {
		log.WarnContext(ctx, "list BGP table routes", "error", err, "table", table)

		return nil, fmt.Errorf("list BGP routes in table %d: %w", table, err)
	}

	return routes, nil
}

func (netifRouteWriter) ReconcileTableRoute(
	ctx context.Context,
	log *slog.Logger,
	route netif.RouteSpec,
) error {
	if err := netif.ReconcileTableRoute(ctx, log, route); err != nil {
		log.ErrorContext(ctx, "reconcile BGP table route", "err", err, "route", route)

		return fmt.Errorf("reconcile BGP table route: %w", err)
	}

	return nil
}

func (netifRouteWriter) DeleteTableRoute(
	ctx context.Context,
	log *slog.Logger,
	route netif.RouteSpec,
) error {
	if err := netif.DeleteTableRoute(ctx, log, route); err != nil {
		log.ErrorContext(ctx, "delete BGP table route", "err", err, "route", route)

		return fmt.Errorf("delete BGP table route: %w", err)
	}

	return nil
}

func (netifRouteWriter) ListProtocolRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]netif.CurrentRoute, error) {
	routes, err := netif.ListProtocolRoutes(ctx, log, family, tableID, protocol)
	if err != nil {
		log.ErrorContext(ctx, "list BGP table routes", "err", err, "table_id", tableID)

		return nil, fmt.Errorf("list BGP table routes: %w", err)
	}

	return routes, nil
}

// FIB reconciles accepted BGP paths into the owned kernel routing tables.
type FIB struct {
	cfg     FIBConfig
	log     *slog.Logger
	writer  RouteWriter
	mu      sync.Mutex
	desired map[string]desiredRoute
	sweep   sync.Once
	armed   bool
}

const (
	listedDefaultRoute = "default"
	ipv4DefaultPrefix  = "0.0.0.0/0"
	ipv6DefaultPrefix  = "::/0"
	ipv4RouteFamily    = "inet"
	ipv6RouteFamily    = "inet6"
)

type desiredRoute struct {
	peer    string
	nextHop netip.Addr
	gateway string
}

// NewFIB constructs a kernel route installer during BGP speaker or external
// session initialization for the routing tables listed in cfg.Tables.
//
// It clones cfg.Tables and cfg.ProtectedMainRoutes, uses [slog.Default] when
// log is nil, and binds the live netif RouteWriter. The returned FIB starts
// with stale-route sweeping disarmed until ArmSweep is called.
//
// Example:
//
//	Input:  tables [100, 101] and internal interface lan0 during startup
//	Output: FIB ready to install and withdraw BGP routes in those tables.
func NewFIB(cfg FIBConfig, log *slog.Logger) *FIB {
	return newFIB(cfg, log, netifRouteWriter{})
}

// NewFIBWithWriter constructs a FIB backed by writer.
//
// Internal and external BGP tests call NewFIBWithWriter with a fake
// RouteWriter to observe route installs and deletions without modifying kernel
// tables.
//
// Example:
//
//	Passing an in-memory RouteWriter lets Speaker tests verify stale-route
//	sweeps and peer-down withdrawals without root privileges.
func NewFIBWithWriter(cfg FIBConfig, log *slog.Logger, writer RouteWriter) *FIB {
	return newFIB(cfg, log, writer)
}

func newFIB(cfg FIBConfig, log *slog.Logger, writer RouteWriter) *FIB {
	if log == nil {
		log = slog.Default()
	}

	cfg.Tables = append([]int(nil), cfg.Tables...)
	cfg.ProtectedMainRoutes = slices.Clone(cfg.ProtectedMainRoutes)

	return &FIB{
		cfg:     cfg,
		log:     log,
		writer:  writer,
		mu:      sync.Mutex{},
		desired: make(map[string]desiredRoute),
		sweep:   sync.Once{},
		armed:   false,
	}
}

// ArmSweep enables stale-route pruning in SweepStale once the speaker or
// session startup grace period finishes restoring retained paths.
//
// Calling ArmSweep multiple times is idempotent through [sync.Once]. Before
// ArmSweep runs, SweepStale returns nil without deleting any kernel routes.
//
// Example:
//
//	Input:  peer End-of-RIB arrives after graceful restart recovery
//	Output: sweep gate opened so SweepStale can remove stale kernel routes.
func (f *FIB) ArmSweep() {
	f.sweep.Do(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.armed = true
	})
}

// Apply reconciles one accepted best-path announcement or withdrawal from a
// BGP peer into every kernel routing table owned by FIB.
//
// For announcements, Apply validates event.Prefix and event.NextHop, records
// desired state under FIB.mu, and installs routes across cfg.Tables. For
// withdrawals, it removes matching peer routes and unused next-hop
// dependencies. Invalid prefixes or next hops return a wrapped static error.
//
// Example:
//
//	Input:  best-path event 2001:db8:40::/48 via fe80::1 from peer 10.0.0.2
//	Output: kernel route installed in every configured routing table.
func (f *FIB) Apply(ctx context.Context, event PathEvent) error {
	prefix, err := pathPrefix(event.Prefix)
	if err != nil {
		return err
	}

	if !event.Withdrawn && !event.NextHop.IsValid() {
		f.log.WarnContext(
			ctx,
			"reject BGP path with invalid next hop",
			"prefix",
			prefix,
			"err",
			errInvalidNextHop,
		)

		return fmt.Errorf("%w: %s", errInvalidNextHop, prefix)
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

// SweepStale removes RTPROT_BGP kernel routes owned by FIB that are no
// longer present in desired state during periodic stale-route reconciliation.
//
// When ArmSweep has not been called, SweepStale returns nil without reading
// kernel tables. Otherwise it scans IPv4 and IPv6 routes in each owned table
// and deletes unreferenced routes while preserving ProtectedMainRoutes.
//
// Example:
//
//	Input:  armed FIB with stale 198.51.100.0/24 left from previous run
//	Output: stale route deleted from kernel tables while live routes stay.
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

	if err := f.sweepNextHopDependencies(ctx); err != nil {
		f.log.WarnContext(ctx, "sweep unused BGP next hops", "error", err)
		sweepErr = errors.Join(sweepErr, err)
	}

	return sweepErr
}

// Installed lists all sorted prefixes currently installed in at least one
// owned kernel table when Session.KeepRoutes snapshots retained routes.
//
// Invalid destination strings reported by the kernel are logged and skipped.
// Returns a wrapped error if listing kernel routes fails.
//
// Example:
//
//	Input:  status check on table 100 after learning two BGP prefixes
//	Output: sorted slice of prefixes currently installed by MWAN BGP.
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
			f.log.WarnContext(
				ctx,
				"ignore installed BGP route with invalid destination",
				"destination",
				destination,
				"err",
				err,
			)

			continue
		}

		prefixes = append(prefixes, prefix.Masked())
	}

	slices.SortFunc(prefixes, netip.Prefix.Compare)

	return prefixes, nil
}

// WithdrawExact deletes only the exact prefix owned by peer across all
// configured tables when a retained or individual prefix expires.
//
// More specific routes remain intact, and a route currently owned by a
// different peer is left untouched. Returns an error if prefix is invalid or
// kernel route deletion fails.
//
// Example:
//
//	Input:  peer 2001:db8::1 withdraws 2001:db8:40::/48
//	Output: 2001:db8:40::/48 deleted from all configured kernel tables.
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

	err = f.removeDesiredPrefix(ctx, peer, masked)
	if f.providerNextHops(masked) {
		err = errors.Join(err, f.reconcileProviderPaths(ctx, netip.Prefix{}, false))
	}

	return err
}

// WithdrawPeer removes every desired and installed kernel route originated
// by peer when a BGP session drops or stops.
//
// Routes learned from other peers remain installed. When provider next-hop
// mode is enabled, remaining provider paths are reconciled after removal.
//
// Example:
//
//	Input:  BGP session to peer 2001:db8::1 drops after BFD timeout
//	Output: all kernel routes learned from 2001:db8::1 withdrawn.
func (f *FIB) WithdrawPeer(ctx context.Context, peer string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	var withdrawErr error
	removedProviderPath := false

	for prefixText, desired := range f.desired {
		if desired.peer != peer {
			continue
		}

		prefix, err := netip.ParsePrefix(prefixText)
		if err != nil {
			continue
		}

		if err := f.removeDesiredPrefix(ctx, peer, prefix); err != nil {
			withdrawErr = errors.Join(withdrawErr, err)
		}

		removedProviderPath = removedProviderPath || f.providerNextHops(prefix)
	}

	if removedProviderPath {
		withdrawErr = errors.Join(withdrawErr, f.reconcileProviderPaths(ctx, netip.Prefix{}, false))
	}

	return withdrawErr
}

// CoversConnected reports whether prefix overlaps a connected route in the
// configured kernel routing table.
//
// The internal BGP speaker calls CoversConnected before installing a learned
// path so connected subnets are not shadowed by BGP routes.
//
// Example:
//
//	A learned 10.0.0.0/24 route returns true when 10.0.0.0/24 is already
//	directly connected on a local interface.
func (f *FIB) CoversConnected(ctx context.Context, prefix netip.Prefix) (bool, error) {
	return f.coversConnected(ctx, prefix)
}

func (f *FIB) sweepFamily(ctx context.Context, tableID int, family string) error {
	routes, err := f.writer.ListProtocolRoutes(ctx, f.log, family, tableID, unix.RTPROT_BGP)
	if err != nil {
		f.log.ErrorContext(ctx, "list BGP table routes", "err", err, "table_id", tableID)

		return fmt.Errorf("list table %d BGP routes: %w", tableID, err)
	}

	var sweepErr error

	for _, route := range routes {
		// Another installer can write BGP routes for a different device
		// in the same table.
		if route.Dev != f.cfg.InternalIface ||
			(f.cfg.ProviderNextHops && route.Metric != f.kernelMetric(family)) {
			continue
		}

		// Kernel route listings use default for each address family's default route
		if route.Dest == listedDefaultRoute {
			route.Dest = defaultPrefix(family)
		}

		if _, ok := f.desired[route.Dest]; ok ||
			f.protectedMainRoute(tableID, family, route.Dest, route.Metric) {
			continue
		}

		if err := f.deleteRoute(ctx, "", tableID, family, route); err != nil {
			sweepErr = errors.Join(sweepErr, err)
		}
	}

	return sweepErr
}

func (f *FIB) coversConnected(ctx context.Context, prefix netip.Prefix) (bool, error) {
	masked, err := pathPrefix(prefix)
	if err != nil {
		return false, err
	}

	routes, err := f.writer.ListProtocolRoutes(
		ctx,
		f.log,
		prefixFamily(masked),
		unix.RT_TABLE_MAIN,
		unix.RTPROT_KERNEL,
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

func prefixFamily(prefix netip.Prefix) string {
	if prefix.Addr().Is4() {
		return ipv4RouteFamily
	}

	return ipv6RouteFamily
}

func defaultPrefix(family string) string {
	if family == ipv4RouteFamily {
		return ipv4DefaultPrefix
	}

	return ipv6DefaultPrefix
}

func (f *FIB) withdraw(ctx context.Context, peer string, prefix netip.Prefix) error {
	matched := make([]netip.Prefix, 0)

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
		if err := f.removeDesiredPrefix(ctx, peer, matchedPrefix); err != nil {
			withdrawErr = errors.Join(withdrawErr, err)
		}
	}

	return withdrawErr
}

func (f *FIB) removeDesiredPrefix(ctx context.Context, peer string, prefix netip.Prefix) error {
	previous := f.desired[prefix.String()]
	delete(f.desired, prefix.String())
	if err := f.deletePrefix(ctx, peer, prefix); err != nil {
		return err
	}

	return f.removeUnusedDependency(ctx, prefix, previous.gateway)
}

func pathPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if !prefix.IsValid() {
		slog.Warn("reject invalid BGP path prefix", "prefix", prefix, "err", errInvalidPathPrefix)

		return netip.Prefix{}, fmt.Errorf("%w: %s", errInvalidPathPrefix, prefix)
	}

	return prefix.Masked(), nil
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
		var err error
		if f.providerNextHops(prefix) {
			route.Metric = f.kernelMetric(route.Family)
			err = f.reconcileProviderPath(ctx, route)
		} else {
			err = f.writer.ReconcileTableRoute(ctx, f.log, route)
		}

		if err != nil {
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
		metric := f.kernelMetric(route.Family)
		if f.protectedMainRoute(tableID, route.Family, route.Dest, metric) {
			continue
		}

		current := netif.CurrentRoute{
			Family:   route.Family,
			Dest:     route.Dest,
			Via:      route.Via,
			Dev:      route.Dev,
			TableID:  route.TableID,
			Protocol: route.Protocol,
			Metric:   metric,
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
	current netif.CurrentRoute,
) error {
	route := netif.RouteSpec{
		Family:   family,
		Dest:     current.Dest,
		Via:      current.Via,
		Dev:      current.Dev,
		TableID:  tableID,
		Metric:   current.Metric,
		Protocol: unix.RTPROT_BGP,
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

func (f *FIB) route(prefix netip.Prefix, tableID int) netif.RouteSpec {
	return netif.RouteSpec{
		Family:   prefixFamily(prefix),
		Dest:     prefix.String(),
		Via:      "",
		Dev:      f.cfg.InternalIface,
		TableID:  tableID,
		Metric:   int(f.cfg.Metric),
		Protocol: unix.RTPROT_BGP,
	}
}
