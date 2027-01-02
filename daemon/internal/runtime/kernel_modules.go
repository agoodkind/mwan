package runtime

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/gklog/correlation"
	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/dnsresolver"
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
	"goodkind.io/mwan/core/wanstate"
	ebpfbackend "goodkind.io/mwan/daemon/internal/backends/ebpf"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	nftbackend "goodkind.io/mwan/daemon/internal/backends/nftables"
	systemdbackend "goodkind.io/mwan/daemon/internal/backends/systemd"
	"goodkind.io/mwan/daemon/internal/pd"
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
			return pd.NewAssignmentSource(connections, delegations, pd.New(log))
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
		OpenRAClient: nlbackend.NewRAOpener(),
	}
}

func init() {
	controller.Register(
		"links",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return links.New(cfg, nlbackend.NewLinkBackend())
		},
	)
	controller.Register(
		"autoconfiguration",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return autoconfiguration.New(cfg, nlbackend.NewPolicyBackend())
		},
	)
	controller.Register(
		"addresses",
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return addresses.New(cfg, nlbackend.NewAddressBackend())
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
