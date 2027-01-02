package runtime

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"

	"golang.org/x/sys/unix"

	"goodkind.io/gklog/correlation"
	coreapi "goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgp/ebgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/controller/moduleconfig"
	"goodkind.io/mwan/core/dataplane"
	coredhcp "goodkind.io/mwan/core/dhcp"
	"goodkind.io/mwan/core/dnsresolver"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/kernel/addresses"
	"goodkind.io/mwan/core/kernel/autoconfiguration"
	"goodkind.io/mwan/core/kernel/firewall"
	"goodkind.io/mwan/core/kernel/links"
	"goodkind.io/mwan/core/kernel/npt"
	"goodkind.io/mwan/core/kernel/resolver"
	"goodkind.io/mwan/core/kernel/steering"
	"goodkind.io/mwan/core/kernel/wanroutes"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/prefixdelegation"
	"goodkind.io/mwan/core/wanstate"
	dhcpbackend "goodkind.io/mwan/daemon/internal/backends/dhcp"
	ebpfbackend "goodkind.io/mwan/daemon/internal/backends/ebpf"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	gobgpbackend "goodkind.io/mwan/daemon/internal/backends/gobgp"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	nftbackend "goodkind.io/mwan/daemon/internal/backends/nftables"
	systemdbackend "goodkind.io/mwan/daemon/internal/backends/systemd"
)

type kernelSteeringBackend struct {
	nft *nftbackend.SteeringApplier
}

func (b kernelSteeringBackend) ApplyRules(
	ctx context.Context,
	log *slog.Logger,
	rules []steering.Rule,
) error {
	if err := b.nft.ApplyRules(ctx, log, rules); err != nil {
		log.WarnContext(ctx, "runtime: apply steering rules failed", "err", err)

		return fmt.Errorf("apply steering rules: %w", err)
	}

	return nil
}

func (kernelSteeringBackend) ListInternalIPv6Routes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (map[netip.Prefix]netstate.CurrentRoute, error) {
	routes, err := nlbackend.ListInternalIPv6Routes(ctx, log, iface)
	if err != nil {
		log.WarnContext(
			ctx,
			"runtime: list internal IPv6 routes failed",
			"iface",
			iface,
			"err",
			err,
		)

		return nil, fmt.Errorf("list internal IPv6 routes: %w", err)
	}

	return routes, nil
}

type kernelNPTNATBackend struct {
	nft *nftbackend.NPTApplier
}

func (b kernelNPTNATBackend) ApplyNAT(
	ctx context.Context,
	log *slog.Logger,
	desired npt.DesiredRules,
) error {
	if err := b.nft.ApplyNAT(ctx, log, desired); err != nil {
		log.WarnContext(ctx, "runtime: apply NPT NAT rules failed", "err", err)

		return fmt.Errorf("apply NPT NAT rules: %w", err)
	}

	return nil
}

func (kernelNPTNATBackend) RenderTable(
	ctx context.Context,
	log *slog.Logger,
) (npt.RenderedTable, error) {
	table, err := nftbackend.RenderNPTTable(ctx, log)
	if err != nil {
		log.WarnContext(ctx, "runtime: render NPT table failed", "err", err)

		return table, fmt.Errorf("render NPT table: %w", err)
	}

	return table, nil
}

func (kernelNPTNATBackend) VerifyNFTEdgeUnused(
	ctx context.Context,
	record controller.NPTEdgeRecord,
) error {
	if err := nftbackend.VerifyNFTEdgeUnused(ctx, record); err != nil {
		slog.WarnContext(ctx, "runtime: verify NPT edge unused failed", "err", err)

		return fmt.Errorf("verify NPT edge unused: %w", err)
	}

	return nil
}

func (kernelNPTNATBackend) IPv4TranslationReadiness(
	ctx context.Context,
	wan npt.WAN,
	internal netip.Prefix,
) wanstate.FamilyTranslation {
	return nftbackend.IPv4TranslationReadiness(ctx, wan, internal)
}

func (kernelNPTNATBackend) LinkIndexByName(name string) (int, error) {
	index, err := nlbackend.LinkIndexByName(name)
	if err != nil {
		slog.Warn("runtime: resolve link index failed", "name", name, "err", err)

		return 0, fmt.Errorf("resolve link index %s: %w", name, err)
	}

	return index, nil
}

func (kernelNPTNATBackend) LinkMatchesIdentity(
	index int,
	name string,
	identity string,
) (bool, error) {
	matched, err := nlbackend.LinkMatchesIdentity(index, name, identity)
	if err != nil {
		slog.Warn("runtime: check link identity failed", "index", index, "err", err)

		return false, fmt.Errorf("check link identity %d: %w", index, err)
	}

	return matched, nil
}

func (kernelNPTNATBackend) ListAddrs(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) ([]netstate.CurrentAddr, error) {
	addrs, err := nlbackend.ListAddrs(ctx, log, iface)
	if err != nil {
		log.WarnContext(ctx, "runtime: list addresses failed", "iface", iface, "err", err)

		return nil, fmt.Errorf("list addresses %s: %w", iface, err)
	}

	return addrs, nil
}

func newKernelNPTBackend() npt.Backend {
	return npt.Backend{
		NATBackend: kernelNPTNATBackend{nft: nftbackend.NewNPTApplier()},
		NewPrefixSource: func(
			connections func() []interfaceintent.Connection,
			delegations *netstate.DHCPv6PDStore,
			log *slog.Logger,
		) npt.PrefixSource {
			return prefixdelegation.NewAssignmentSource(
				connections,
				delegations,
				prefixdelegation.New(log, nlbackend.NewPrefixProbe(log)),
			)
		},
		OpenTranslator: func() (npt.EbpfTranslator, error) {
			translator, err := ebpfbackend.New()
			if err != nil {
				slog.Warn("runtime: open eBPF translator failed", "err", err)

				return nil, fmt.Errorf("open eBPF translator: %w", err)
			}

			return translator, nil
		},
	}
}

func newKernelResolverBackend() resolver.Backend {
	return resolver.Backend{
		DNSDeps: func() dnsresolver.Dependencies {
			return dnsresolver.Dependencies{
				Store:  fsbackend.NewOS(),
				Links:  nlbackend.NewLinkLookup(),
				Opener: systemdbackend.NewResolvedOpener(),
			}
		},
		OpenRAClient: nlbackend.NewRAOpener(
			func(iface string, log *slog.Logger) (nlbackend.RawRAClient, error) {
				return dhcpbackend.OpenRAClient(iface, log)
			},
		),
	}
}

func newJournalIO() nlbackend.JournalIO {
	return nlbackend.JournalIO{
		Read:  fsbackend.NewOS().ReadFile,
		Write: fsbackend.Write,
	}
}

func newAddressBackendDeps() nlbackend.AddressBackendDeps {
	return nlbackend.AddressBackendDeps{
		JournalIO: newJournalIO(),
		OpenLeaseStore: func(leaseDir string) (addresses.LeaseStore, error) {
			store, err := fsbackend.NewLeaseRecoveryStore(leaseDir)
			if err != nil {
				slog.Warn("runtime: open lease store failed", "dir", leaseDir, "err", err)

				return nil, fmt.Errorf("open lease store %s: %w", leaseDir, err)
			}

			return &runtimeLeaseStoreAdapter{inner: store}, nil
		},
		StartDHCPv4: func(
			ctx context.Context,
			log *slog.Logger,
			cfg netstate.DHCPConfig,
		) addresses.DHCPv4Client {
			client := coredhcp.NewClient4(coredhcp.Client4Deps{
				Config:        cfg,
				Log:           log,
				Clock:         clock.NewReal(),
				Links:         dhcpbackend.NetLinkOps{},
				Opener:        dhcpbackend.NewOpener4(cfg.Iface, log),
				BackoffJitter: nil,
			})
			client.Start(ctx)

			return &runtimeDHCPv4ClientAdapter{inner: client}
		},
		StartDHCPv6: func(
			ctx context.Context,
			log *slog.Logger,
			cfg netstate.DHCPv6PDConfig,
		) (addresses.DHCPv6Client, error) {
			client, err := coredhcp.NewClient6(coredhcp.Client6Deps{
				Config: cfg,
				Log:    log,
				Clock:  clock.NewReal(),
				Links:  dhcpbackend.NetLinkOps{},
				Opener: dhcpbackend.NewOpener6(),
				OpenRA: func(iface string, raLog *slog.Logger) (coredhcp.NDPSocket, error) {
					return dhcpbackend.OpenRAClient(iface, raLog)
				},
				ValidateDUID: dhcpbackend.ValidateDUID,
				GenerateXID:  dhcpbackend.GenerateTransactionID,
			})
			if err != nil {
				log.WarnContext(
					ctx,
					"runtime: start DHCPv6 client failed",
					"iface",
					cfg.Iface,
					"err",
					err,
				)

				return nil, fmt.Errorf("start DHCPv6 client on %s: %w", cfg.Iface, err)
			}

			client.Start(ctx)

			return &runtimeDHCPv6ClientAdapter{
				inner: client,
				decline: func(address netip.Addr) bool {
					return client.DeclineAddress(ctx, address)
				},
			}, nil
		},
	}
}

func init() {
	controller.Register(
		"links",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return links.New(cfg, nlbackend.NewLinkBackend(newJournalIO()))
		},
	)
	controller.Register(
		"autoconfiguration",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return autoconfiguration.New(cfg, nlbackend.NewPolicyBackend(newJournalIO()))
		},
	)
	controller.Register(
		"addresses",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return addresses.New(cfg, nlbackend.NewAddressBackend(newAddressBackendDeps()))
		},
	)
	controller.Register(
		"resolver",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return resolver.New(cfg, newKernelResolverBackend(), clock.NewReal())
		},
	)
	controller.Register(
		"firewall",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return firewall.New(cfg, nftbackend.NewFirewallApplier())
		},
	)
	controller.Register(
		"npt",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return npt.New(cfg, newKernelNPTBackend())
		},
	)
	controller.Register(
		"wan.routes",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return wanroutes.New(cfg, nlbackend.NewRoutingBackend())
		},
	)
	controller.Register(
		"steering",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return steering.New(cfg, kernelSteeringBackend{nft: nftbackend.NewSteeringApplier()})
		},
	)
	controller.Register(
		ebgp.ModuleName,
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return ebgp.New(cfg, newEBGPDeps())
		},
	)
}

func newEBGPDeps() ebgp.Dependencies {
	return ebgp.Dependencies{
		NewSession: func(cfg bgpsession.Config, log *slog.Logger) (*bgp.Session, error) {
			fib := nlbackend.NewBGPFIBAdapter()

			return bgp.NewSession(
				cfg,
				log,
				bgp.SessionDependencies{
					Speaker:     gobgpbackend.NewSpeaker(log),
					FIBWriter:   fib,
					RouteLookup: fib,
					Clock:       bgp.SystemClock{},
				},
			)
		},
		Transport: nlbackend.NewBGPTransportAdapter(),
	}
}

func startControllerSpan(
	ctx context.Context,
	operation string,
	attrs ...controller.SpanAttr,
) context.Context {
	ctx, corr := correlation.Ensure(ctx, "")
	pairs := make([]correlation.IdentityAttribute, 0, 1+len(attrs))
	pairs = append(pairs, correlation.IdentityAttribute{Key: "operation", Value: operation})

	for _, attr := range attrs {
		pairs = append(pairs, correlation.IdentityAttribute{Key: attr.Key, Value: attr.Value})
	}

	corr = corr.Child().WithIdentityAttributes(pairs...)

	return correlation.WithContext(ctx, corr)
}

func wireControllerBackends(dcfg *controller.Config) {
	if dcfg.MonitorFactory == nil {
		dcfg.MonitorFactory = nlbackend.MonitorFactory()
	}

	if dcfg.Sysctl == nil {
		dcfg.Sysctl = nlbackend.NewSysctl(slog.Default(), false)
	}

	if dcfg.NftWatcher == nil {
		dcfg.NftWatcher = nftbackend.NewWatcher()
	}

	if dcfg.StartSpan == nil {
		dcfg.StartSpan = startControllerSpan
	}
}

type runtimeLeaseStoreAdapter struct {
	inner *fsbackend.LeaseRecoveryStore
}

func (a *runtimeLeaseStoreAdapter) PruneUnconfigured(active map[string]bool) error {
	if err := a.inner.PruneUnconfigured(active); err != nil {
		slog.Warn("runtime: prune unconfigured leases failed", "err", err)

		return fmt.Errorf("prune unconfigured leases: %w", err)
	}

	return nil
}

func (a *runtimeLeaseStoreAdapter) LoadDHCPv4(
	connectionID string,
	ifIndex int,
	actualName string,
	clientID []byte,
) (*netstate.LeaseInfo, error) {
	link, err := net.InterfaceByIndex(ifIndex)
	if err != nil || link.Name != actualName {
		return nil, os.ErrNotExist
	}

	lease, err := a.inner.LoadDHCPv4(connectionID, link, clientID)
	if err != nil {
		slog.Warn("runtime: load DHCPv4 lease failed", "connection", connectionID, "err", err)

		return nil, fmt.Errorf("load DHCPv4 lease %s: %w", connectionID, err)
	}

	return lease, nil
}

func (a *runtimeLeaseStoreAdapter) SaveDHCPv4(
	connectionID string,
	ifaceName string,
	clientID []byte,
	lease netstate.LeaseInfo,
) error {
	if err := a.inner.SaveDHCPv4(connectionID, ifaceName, clientID, lease); err != nil {
		slog.Warn("runtime: save DHCPv4 lease failed", "connection", connectionID, "err", err)

		return fmt.Errorf("save DHCPv4 lease %s: %w", connectionID, err)
	}

	return nil
}

func (a *runtimeLeaseStoreAdapter) LoadDHCPv6(
	connectionID string,
	ifIndex int,
	actualName string,
	config netstate.DHCPv6PDConfig,
) (*netstate.DHCPv6PDLease, error) {
	link, err := net.InterfaceByIndex(ifIndex)
	if err != nil || link.Name != actualName {
		return nil, os.ErrNotExist
	}

	lease, err := a.inner.LoadDHCPv6(connectionID, link, config)
	if err != nil {
		slog.Warn("runtime: load DHCPv6 lease failed", "connection", connectionID, "err", err)

		return nil, fmt.Errorf("load DHCPv6 lease %s: %w", connectionID, err)
	}

	return lease, nil
}

func (a *runtimeLeaseStoreAdapter) SaveDHCPv6(
	connectionID string,
	lease netstate.DHCPv6PDLease,
) error {
	if err := a.inner.SaveDHCPv6(connectionID, lease); err != nil {
		slog.Warn("runtime: save DHCPv6 lease failed", "connection", connectionID, "err", err)

		return fmt.Errorf("save DHCPv6 lease %s: %w", connectionID, err)
	}

	return nil
}

func (a *runtimeLeaseStoreAdapter) Delete(
	connectionID string,
	protocol netstate.LeaseProtocol,
) error {
	if err := a.inner.Delete(connectionID, protocol); err != nil {
		slog.Warn(
			"runtime: delete lease failed",
			"connection",
			connectionID,
			"protocol",
			protocol,
			"err",
			err,
		)

		return fmt.Errorf("delete lease %s (%s): %w", connectionID, protocol, err)
	}

	return nil
}

type runtimeDHCPv4ClientAdapter struct {
	inner *coredhcp.Client4
}

func (a *runtimeDHCPv4ClientAdapter) Events() <-chan netstate.LeaseInfo { return a.inner.Events }

func (a *runtimeDHCPv4ClientAdapter) LastLease() netstate.LeaseInfo { return a.inner.LastLease() }
func (a *runtimeDHCPv4ClientAdapter) VerifyLease()                  { a.inner.VerifyLease() }

type runtimeDHCPv6ClientAdapter struct {
	inner   *coredhcp.Client6
	decline func(netip.Addr) bool
}

func (a *runtimeDHCPv6ClientAdapter) Events() <-chan struct{} { return a.inner.Events }

func (a *runtimeDHCPv6ClientAdapter) LastLease() netstate.DHCPv6PDLease { return a.inner.LastLease() }

func (a *runtimeDHCPv6ClientAdapter) RecoveryDone() <-chan struct{} { return a.inner.RecoveryDone() }
func (a *runtimeDHCPv6ClientAdapter) Wake()                         { a.inner.Wake() }
func (a *runtimeDHCPv6ClientAdapter) DeclineAddress(address netip.Addr) bool {
	return a.decline(address)
}

func buildDaemonModuleConfigs(
	daemonCfg config.DaemonSection,
	role string,
	backend dataplane.Dataplane,
) (controller.ModuleConfigSet, error) {
	result, err := moduleconfig.Build(daemonCfg, role, backend)
	if err != nil {
		slog.Warn("Daemon role configuration failed.", "role", role, "err", err)

		return result, fmt.Errorf("configuring daemon role %q: %w", role, err)
	}

	return result, nil
}

// All BGP sessions share the router ID from [bgp].
func withSessionRouterID(
	settings ebgp.Config,
	routerIDText string,
	logger *slog.Logger,
) (ebgp.Config, error) {
	if len(settings.Sessions) == 0 {
		return settings, nil
	}

	routerID, err := netip.ParseAddr(routerIDText)
	if err == nil {
		err = bgpsession.ValidateRouterID(routerID)
	}

	if err != nil {
		logger.Warn("daemon: BGP session router ID rejected", "router_id", routerIDText, "err", err)

		return settings, fmt.Errorf(
			"invalid [bgp] router_id %q for external bgp sessions: %w",
			routerIDText,
			err,
		)
	}

	sessions := make([]ebgp.Session, 0, len(settings.Sessions))
	for _, session := range settings.Sessions {
		session.Config.RouterID = routerID
		sessions = append(sessions, session)
	}

	settings.Sessions = sessions

	return settings, nil
}

type bgpSpeakerHandle struct {
	mu      sync.Mutex
	speaker *bgp.Speaker
	cfg     bgp.Config
	log     *slog.Logger
}

func newBGPSpeaker(
	ctx context.Context,
	cfg *config.Config,
	preserved forwarding.State,
	log *slog.Logger,
) (*bgpSpeakerHandle, error) {
	if !cfg.BGP.Enabled {
		return nil, nil
	}

	bgpCfg, err := BGPConfigFromConfig(cfg, preserved, log)
	if err != nil {
		return nil, err
	}

	speaker := bgp.NewSpeaker(
		bgpCfg,
		log,
		bgp.SpeakerDependencies{
			Speaker: gobgpbackend.NewSpeaker(log),
			Alerts:  nil,
			Clock:   bgp.SystemClock{},
		},
	)
	configureBGPFIB(ctx, cfg, speaker, log)
	if err := speaker.Start(ctx); err != nil {
		log.ErrorContext(ctx, "start BGP speaker failed", "err", err)

		return nil, fmt.Errorf("start BGP speaker: %w", err)
	}

	return &bgpSpeakerHandle{
		mu:      sync.Mutex{},
		speaker: speaker,
		cfg:     bgpCfg,
		log:     log,
	}, nil
}

// BGPConfigFromConfig converts the daemon's BGP section into a core/bgp speaker
// Config and validates dynamic neighbor prefixes and BFD timers.
//
// Runtime startup and reload call BGPConfigFromConfig before creating or
// updating the internal BGP speaker.
//
// Example:
//
//	Invalid dynamic_bfd timers return a wrapped validation error before
//	any GoBGP server starts.
func BGPConfigFromConfig(
	cfg *config.Config,
	preserved forwarding.State,
	log *slog.Logger,
) (bgp.Config, error) {
	bgpCfg := bgp.Config{
		Enabled:                 cfg.BGP.Enabled,
		RequireReady:            true,
		ASN:                     cfg.BGP.ASN,
		RouterID:                cfg.BGP.RouterID,
		NextHopV6:               cfg.BGP.NextHopV6,
		KeepaliveSeconds:        cfg.BGP.KeepaliveSeconds,
		HoldSeconds:             cfg.BGP.HoldSeconds,
		ListenPort:              cfg.BGP.ListenPort,
		Neighbors:               nil,
		NeighborsV6:             nil,
		DynamicNeighborPrefixes: nil,
		DynamicBFD:              cloneBFDTimers(cfg.BGP.DynamicBFD),
		LearnedRouteIface:       cfg.BGP.LearnedRouteIface,
		Announce: bgp.AnnounceConfig{
			IPv4: cfg.BGP.Announce.IPv4,
			IPv6: cfg.BGP.Announce.IPv6,
		},
		GracefulRestart: bgp.GracefulRestartConfig{
			Enabled:             cfg.BGP.GracefulRestart.Enabled,
			RestartTime:         cfg.BGP.GracefulRestart.RestartTime,
			NotificationEnabled: cfg.BGP.GracefulRestart.NotificationEnabled,
		},
		PreservedForwarding: preserved,
	}

	if cfg.BGP.DynamicBFD != nil {
		if err := cfg.BGP.DynamicBFD.Validate(); err != nil {
			if log != nil {
				log.Error("validate BGP dynamic_bfd failed", "error", err)
			}

			return bgp.Config{}, fmt.Errorf("validate BGP dynamic_bfd: %w", err)
		}
	}

	neighbors, err := buildNeighborConfigs(cfg.BGP.Neighbors, "ipv4", log)
	if err != nil {
		return bgp.Config{}, err
	}

	neighborsV6, err := buildNeighborConfigs(cfg.BGP.NeighborsV6, "ipv6", log)
	if err != nil {
		return bgp.Config{}, err
	}

	bgpCfg.Neighbors = neighbors
	bgpCfg.NeighborsV6 = neighborsV6

	for _, prefixText := range cfg.BGP.DynamicNeighbors {
		prefix, err := netip.ParsePrefix(prefixText)
		if err != nil {
			if log != nil {
				log.Error(
					"parse BGP dynamic neighbor failed",
					"dynamic_neighbor",
					prefixText,
					"error",
					err,
				)
			}

			return bgp.Config{}, fmt.Errorf("parse BGP dynamic neighbor %q: %w", prefixText, err)
		}

		bgpCfg.DynamicNeighborPrefixes = append(bgpCfg.DynamicNeighborPrefixes, prefix.Masked())
	}

	return bgpCfg, nil
}

func buildNeighborConfigs(
	neighbors []config.BGPNeighbor,
	family string,
	log *slog.Logger,
) ([]bgp.NeighborConfig, error) {
	result := make([]bgp.NeighborConfig, 0, len(neighbors))
	for index, neighbor := range neighbors {
		if neighbor.BFD != nil {
			if err := neighbor.BFD.Validate(); err != nil {
				if log != nil {
					log.Error(
						"validate BGP neighbor BFD failed",
						"family",
						family,
						"index",
						index,
						"peer",
						neighbor.Address,
						"error",
						err,
					)
				}

				return nil, fmt.Errorf(
					"validate BGP %s neighbor %q BFD: %w",
					family,
					neighbor.Address,
					err,
				)
			}
		}

		result = append(
			result,
			bgp.NeighborConfig{
				Address:   neighbor.Address,
				Interface: neighbor.Interface,
				BFD:       cloneBFDTimers(neighbor.BFD),
			},
		)
	}

	return result, nil
}

func cloneBFDTimers(timers *bfd.Timers) *bfd.Timers {
	if timers == nil {
		return nil
	}

	copied := *timers

	return &copied
}

func configureBGPFIB(
	ctx context.Context,
	cfg *config.Config,
	speaker *bgp.Speaker,
	log *slog.Logger,
) {
	if cfg.BGP.LearnedRouteIface == "" {
		return
	}

	adapter := nlbackend.NewBGPFIBAdapter()
	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables:           tablesFromConfig(cfg),
			InternalIface:    cfg.BGP.LearnedRouteIface,
			Metric:           0,
			Protocol:         netstate.IBGPRouteProtocol,
			ResolveNextHop:   false,
			ProviderNextHops: true,
		},
		log,
		adapter,
		adapter,
	)
	speaker.SetFIB(fib)
	controller.StartIfaceMonitors(
		ctx,
		log,
		nlbackend.MonitorFactory(),
		"BGP next hops",
		[]string{cfg.BGP.LearnedRouteIface},
		cfg.Daemon.Connections,
		func(ctx context.Context, log *slog.Logger, event netstate.Event) {
			if !affectsBGPNextHops(event) {
				return
			}

			if err := fib.Refresh(ctx); err != nil {
				log.WarnContext(ctx, "refresh BGP next hops", "error", err)
			}
		},
	)
}

func affectsBGPNextHops(event netstate.Event) bool {
	switch event.Kind {
	case netstate.EvResync, netstate.EvLinkUp, netstate.EvLinkDown:
		return true
	case netstate.EvRouteAdded, netstate.EvRouteDeleted:
		if event.Family != "inet6" || event.TableID != unix.RT_TABLE_MAIN {
			return false
		}

		return event.Protocol != netstate.IBGPRouteProtocol
	case netstate.EvUnknown,
		netstate.EvAddrAdded,
		netstate.EvAddrDeleted,
		netstate.EvObservationStale,
		netstate.EvObservationFailed,
		netstate.EvUplinkReturned,
		netstate.EvNeighUpdated,
		netstate.EvNeighDeleted:
		return false
	default:
		return false
	}
}

func tablesFromConfig(cfg *config.Config) []int {
	wanNames := make([]string, 0, len(cfg.Daemon.WAN))

	for wanName := range cfg.Daemon.WAN {
		wanNames = append(wanNames, wanName)
	}

	sort.Strings(wanNames)

	tables := make([]int, 0, 1+len(wanNames))
	tables = append(tables, unix.RT_TABLE_MAIN)

	for _, wanName := range wanNames {
		tables = append(tables, cfg.Daemon.WAN[wanName].TableID)
	}

	return tables
}

func (h *bgpSpeakerHandle) SetRouteSink(sink bgpsession.LearnedRouteSink) {
	h.mu.Lock()
	speaker := h.speaker
	h.mu.Unlock()

	if speaker != nil {
		speaker.SetRouteSink(sink)
	}
}

func (h *bgpSpeakerHandle) SetAlerts(notify.Notifier) {}

func (h *bgpSpeakerHandle) Peers(ctx context.Context) ([]bgp.PeerState, error) {
	status, err := h.speaker.Status(ctx)
	if err != nil {
		h.log.WarnContext(ctx, "read BGP peer status failed", "err", err)

		return nil, fmt.Errorf("read BGP peer status: %w", err)
	}

	return status.Peers, nil
}

func (h *bgpSpeakerHandle) Status(ctx context.Context) coreapi.BGPStatus {
	status, err := h.speaker.Status(ctx)
	if err != nil {
		return coreapi.BGPStatus{
			Announcing:   false,
			AnnouncingV4: false,
			AnnouncingV6: false,
			Peers:        nil,
		}
	}

	peers := make([]coreapi.BGPPeerStatus, len(status.Peers))
	for index, peer := range status.Peers {
		peers[index] = coreapi.BGPPeerStatus{
			Address:     peer.Address,
			AFI:         peer.AFI,
			State:       peer.State,
			Established: peer.Established,
			UpSince:     peer.UpSince,
		}
	}

	return coreapi.BGPStatus{
		Announcing:   status.Announcing,
		AnnouncingV4: status.AnnouncingV4,
		AnnouncingV6: status.AnnouncingV6,
		Peers:        peers,
	}
}

func (h *bgpSpeakerHandle) IsEstablished(ctx context.Context) bool {
	status := h.Status(ctx)
	for _, peer := range status.Peers {
		if peer.Established {
			return true
		}
	}

	return false
}

func (h *bgpSpeakerHandle) AnnounceDefault() error {
	return h.SetDefaultAnnouncements(len(h.cfg.Announce.IPv4) > 0, len(h.cfg.Announce.IPv6) > 0)
}

func (h *bgpSpeakerHandle) WithdrawDefault() error {
	return h.SetDefaultAnnouncements(false, false)
}

func (h *bgpSpeakerHandle) SetDefaultAnnouncements(ipv4, ipv6 bool) error {
	statusV4 := forwarding.StatusDown
	if ipv4 {
		statusV4 = forwarding.StatusUp
	}

	statusV6 := forwarding.StatusDown
	if ipv6 {
		statusV6 = forwarding.StatusUp
	}

	if err := h.speaker.ReconcileForwarding(context.Background(), statusV4, statusV6); err != nil {
		h.log.Warn("set default BGP announcements failed", "ipv4", ipv4, "ipv6", ipv6, "err", err)

		return fmt.Errorf("set default BGP announcements: %w", err)
	}

	return nil
}

func (h *bgpSpeakerHandle) ReconcileForwarding(
	ctx context.Context,
	ipv4 forwarding.Status,
	ipv6 forwarding.Status,
) error {
	if err := h.speaker.ReconcileForwarding(ctx, ipv4, ipv6); err != nil {
		h.log.WarnContext(ctx, "reconcile BGP forwarding failed", "err", err)

		return fmt.Errorf("reconcile BGP forwarding: %w", err)
	}

	return nil
}

func (h *bgpSpeakerHandle) Reload(_ context.Context, nextCfg bgp.Config) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if err := bgp.ValidateGlobalReloadUnchanged(h.cfg, nextCfg); err != nil {
		h.log.Warn("validate BGP reload unchanged failed", "err", err)

		return fmt.Errorf("validate BGP reload: %w", err)
	}

	h.cfg = nextCfg

	return nil
}

func (h *bgpSpeakerHandle) Stop(ctx context.Context) error {
	if err := h.speaker.Stop(ctx, h.cfg.GracefulRestart.Enabled); err != nil {
		h.log.WarnContext(ctx, "stop BGP speaker failed", "err", err)

		return fmt.Errorf("stop BGP speaker: %w", err)
	}

	return nil
}
