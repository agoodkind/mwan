package bgpsessions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/netif"
)

var (
	interfaceByName = net.InterfaceByName
	hostAddrList    = func(family int) ([]netlink.Addr, error) {
		return netlink.AddrList(nil, family)
	}
)

const (
	familyV4           = "inet"
	familyV6           = "inet6"
	listedDefaultRoute = "default"
	ipv6DefaultPrefix  = "::/0"
)

// Reconcile starts or stops each configured BGP session according to its
// interface and tunnel endpoint route during Controller reconciliation passes.
//
// After updating sessions, it prunes expired graceful-restart retention
// records, sweeps stale kernel routes owned by previous runs, and publishes
// session snapshots to Env.LiveState. It returns the joined errors from
// session starts, peer connects, journal writes, and route sweeps.
//
// For example, when 6in4 tunnel he0 gains its endpoint route over enatt0:
//
//   - Reconcile starts the he0 GoBGP session and records its route owner.
//   - When the endpoint route disappears, Reconcile stops the session.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()
	if m.stopped {
		return nil
	}

	var reconcileErr error

	now := m.clock.Now()
	for _, entry := range m.sessions {
		if err := m.reconcileSession(ctx, log, entry, now); err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
		}
	}

	if err := m.pruneRetention(ctx, log, now); err != nil {
		reconcileErr = errors.Join(reconcileErr, err)
	}

	if err := m.sweepStaleRoutes(ctx, log, now); err != nil {
		reconcileErr = errors.Join(reconcileErr, err)
	}

	for _, entry := range m.sessions {
		m.publish(entry.cfg.Key())
	}

	return reconcileErr
}

func (m *Module) reconcileSession(
	ctx context.Context,
	log *slog.Logger,
	entry *managedSession,
	now time.Time,
) error {
	name := entry.cfg.Config.Name
	transport, err := sessionTransport(ctx, log, entry.cfg)
	if err != nil {
		return err
	}

	if entry.running && transport != entry.transport {
		log.InfoContext(
			ctx,
			"bgp_sessions: session transport changed",
			"session",
			name,
			"previous",
			entry.transport,
			"current",
			transport,
		)
		m.stopLocked(ctx, log, entry)
	}

	if entry.running {
		connectErr := m.connectWhenDue(ctx, log, entry, now)
		entry.session.RefreshRoutes(ctx)

		return connectErr
	}

	if transport == "" {
		return nil
	}

	if err := m.recordOwner(ctx, log, sessionOwner(entry.cfg)); err != nil {
		return err
	}

	if err := entry.session.Start(ctx); err != nil {
		log.WarnContext(ctx, "bgp_sessions: session start failed", "session", name, "err", err)

		return fmt.Errorf("start bgp session %s: %w", name, err)
	}

	entry.running, entry.transport = true, transport

	return m.connectWhenDue(ctx, log, entry, now)
}

func (m *Module) stopLocked(ctx context.Context, log *slog.Logger, entry *managedSession) {
	if !entry.running {
		entry.session.CancelRetention()

		return
	}

	if err := entry.session.Stop(ctx); err != nil {
		log.WarnContext(
			ctx,
			"bgp_sessions: session stop failed",
			"session",
			entry.cfg.Config.Name,
			"err",
			err,
		)
	}

	entry.running, entry.transport, entry.connectBy = false, "", time.Time{}
}

func sessionTransport(ctx context.Context, log *slog.Logger, cfg Session) (string, error) {
	link, err := interfaceByName(cfg.Iface)
	if err != nil {
		log.DebugContext(
			ctx,
			"bgp_sessions: session interface absent",
			"iface",
			cfg.Iface,
			"err",
			err,
		)

		return "", nil
	}

	if link.Flags&net.FlagUp == 0 {
		log.DebugContext(ctx, "bgp_sessions: session interface down", "iface", cfg.Iface)

		return "", nil
	}

	if cfg.Config.LocalAddress.IsValid() {
		ready, err := localAddressReady(ctx, log, cfg.Iface, link.Index, cfg.Config.LocalAddress)
		if err != nil || !ready {
			return "", err
		}
	}

	if cfg.EndpointDest == "" {
		return fmt.Sprintf("index=%d", link.Index), nil
	}

	routes, err := netif.ListProtocolRoutes(
		ctx,
		log,
		familyV4,
		cfg.EndpointTable,
		netif.TunnelEndpointRouteProtocol,
	)
	if err != nil {
		log.WarnContext(
			ctx,
			"bgp_sessions: endpoint route read failed",
			"table_id",
			cfg.EndpointTable,
			"err",
			err,
		)

		return "", fmt.Errorf("read tunnel endpoint routes of table %d: %w", cfg.EndpointTable, err)
	}

	for _, route := range routes {
		if route.Dest == cfg.EndpointDest {
			return fmt.Sprintf("index=%d endpoint=%s via %s", link.Index, route.Dev, route.Via), nil
		}
	}

	return "", nil
}

func localAddressReady(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	linkIndex int,
	want netip.Addr,
) (bool, error) {
	family := unix.AF_INET6
	if want.Is4() {
		family = unix.AF_INET
	}

	addrs, err := hostAddrList(family)
	if err != nil {
		log.WarnContext(
			ctx,
			"bgp_sessions: session address read failed",
			"iface",
			iface,
			"err",
			err,
		)

		return false, fmt.Errorf("read local addresses for %s: %w", iface, err)
	}

	target := want.Unmap()
	linkLocal := target.IsLinkLocalUnicast()

	for _, addr := range addrs {
		if addr.IP == nil || addr.Flags&unix.IFA_F_TENTATIVE != 0 {
			continue
		}

		if linkLocal && addr.LinkIndex != linkIndex {
			continue
		}

		assigned, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}

		if assigned.Unmap() == target {
			return true, nil
		}
	}

	log.WarnContext(
		ctx,
		"bgp_sessions: session local address not ready",
		"iface",
		iface,
		"local_address",
		target.String(),
	)

	return false, nil
}

// The address module installs configured routes with the protocol number of
// the session routes. The sweep must read only the interfaces and metrics in
// the journal. The sweep does not delete routes for an owner with a future
// restart deadline.
func (m *Module) sweepStaleRoutes(ctx context.Context, log *slog.Logger, now time.Time) error {
	if len(m.owners) == 0 {
		return nil
	}

	// A session can install a route after the listing. The accepted prefixes
	// that the module reads after the listing include every listed live route.
	routes, err := netif.ListProtocolRoutes(ctx, log, familyV6, unix.RT_TABLE_MAIN, unix.RTPROT_BGP)
	if err != nil {
		log.WarnContext(ctx, "bgp_sessions: BGP route read failed", "err", err)

		return fmt.Errorf("read main-table BGP routes: %w", err)
	}

	var sweepErr error
	var staleDestinations []string

	for _, route := range routes {
		owner := routeOwner{Interface: route.Dev, Metric: route.Metric}
		if !slices.Contains(m.owners, owner) || m.retainedOwner(owner, now) {
			continue
		}

		if route.Dest == listedDefaultRoute {
			route.Dest = ipv6DefaultPrefix
		}

		if m.accepts(route) || m.configured(route) {
			continue
		}

		stale := netif.RouteSpec{
			Family:   familyV6,
			Dest:     route.Dest,
			Via:      route.Via,
			Dev:      route.Dev,
			TableID:  unix.RT_TABLE_MAIN,
			Metric:   route.Metric,
			Protocol: unix.RTPROT_BGP,
		}
		staleDestinations = append(staleDestinations, route.Dest+" dev "+route.Dev)
		if err := netif.DeleteTableRoute(ctx, log, stale); err != nil {
			log.WarnContext(
				ctx,
				"bgp_sessions: stale BGP route removal failed",
				"dest",
				route.Dest,
				"err",
				err,
			)
			sweepErr = errors.Join(
				sweepErr,
				fmt.Errorf("remove stale BGP route %s on %s: %w", route.Dest, route.Dev, err),
			)
		}
	}

	if len(staleDestinations) > 0 {
		log.InfoContext(ctx, "bgp_sessions: stale BGP routes found", "routes", staleDestinations)
	}

	if sweepErr != nil {
		return sweepErr
	}

	return m.releaseRemovedOwners(ctx, log)
}

func (m *Module) configured(route netif.CurrentRoute) bool {
	return slices.ContainsFunc(
		m.cfg.ConfiguredRoutes,
		func(configured ConfiguredRoute) bool {
			return configured.Interface == route.Dev && configured.Metric == route.Metric &&
				configured.Dest == route.Dest && (configured.Via == "" || configured.Via == route.Via)
		},
	)
}

func (m *Module) accepts(route netif.CurrentRoute) bool {
	prefix, err := netip.ParsePrefix(route.Dest)
	if err != nil {
		return false
	}

	for _, entry := range m.sessions {
		if !entry.running || entry.cfg.Iface != route.Dev ||
			int(entry.cfg.Config.RouteMetric) != route.Metric {
			continue
		}

		if slices.Contains(entry.session.State().Accepted, prefix.Masked()) {
			return true
		}
	}

	return false
}
