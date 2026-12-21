//go:build netns

package npt

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt/bpf"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	policyConnectionID = "policy"
	policyWANName      = "policywan"
	policyLANName      = "policylan"
	policyInternal     = "fd01:203:405::/48"
	policyExternal     = "2001:db8:1::/48"
)

type policyKernelFixture struct {
	module *Module
	store  *wanstate.Store
	wan    netlink.Link
	ctx    context.Context
}

func newPolicyKernelFixture(t *testing.T, local ...interfaceintent.Address) policyKernelFixture {
	t.Helper()
	inIPv4Namespace(t)
	var wan, lan netlink.Link
	for _, name := range []string{policyWANName, policyLANName} {
		if err := netlink.LinkAdd(&netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{Name: name},
		}); err != nil {
			t.Fatal(err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
		if name == policyWANName {
			wan = link
		} else {
			lan = link
		}
	}
	_, internal, err := net.ParseCIDR(policyInternal)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: lan.Attrs().Index,
		Dst:       internal,
	}); err != nil {
		t.Fatal(err)
	}
	translation := &config.IPv6Translation{
		Mode: config.TranslationNPTv6,
		NPT: &config.NPTv6Translation{
			InternalPrefix: netip.MustParsePrefix(policyInternal),
			ExternalSource: config.PrefixConfigured,
			ExternalPrefix: netip.MustParsePrefix(policyExternal),
			AddressMappings: []config.IPv6AddressMapping{
				{
					Name:         "service",
					Internal:     netip.MustParseAddr("fd01:203:405::2"),
					ExternalHost: netip.MustParseAddr("::1"),
					Direction:    config.AddressMappingBoth,
					Delivery:     interfaceintent.DeliveryLocal,
				},
				{
					Name:         "outbound",
					Internal:     netip.MustParseAddr("fd01:203:405::3"),
					ExternalHost: netip.MustParseAddr("::1"),
					Direction:    config.AddressMappingOutbound,
					Delivery:     interfaceintent.DeliveryRouted,
				},
			},
		},
	}
	connection := interfaceintent.Connection{
		ID:    policyConnectionID,
		Name:  policyWANName,
		Owner: interfaceintent.OwnerMWAN,
		Roles: interfaceintent.RoleProvider,
		IPv6:  &interfaceintent.IPv6{Family: interfaceintent.Family{Addresses: local}},
	}
	store := wanstate.New()
	env := &controller.Env{
		Log:         slog.Default(),
		LiveState:   store,
		Connections: []interfaceintent.Connection{connection},
		OwnedLinks:  &controller.OwnedLinkResults{},
	}
	env.OwnedLinks.Replace([]netif.OwnedLinkResult{
		{
			ConnectionID: policyConnectionID,
			Name:         policyWANName,
			ActualName:   policyWANName,
			IfIndex:      wan.Attrs().Index,
			Status:       netif.OwnedLinkReady,
		},
	})
	ctx, cancel := context.WithCancel(t.Context())
	authority, err := addresses.New(addresses.Config{
		Connections: env.Connections,
		Providers:   map[string]addresses.Provider{policyConnectionID: {IPv6: translation}},
		StateFile:   filepath.Join(t.TempDir(), "addresses.json"),
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := authority.Init(ctx, env); err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := authority.Reconcile(ctx, env.Log); err != nil {
		cancel()
		t.Fatal(err)
	}
	created, err := New(Config{
		InternalInterfaces: []string{policyLANName},
		WANs: []WAN{
			{
				WANRef: controller.WANRef{
					ID:    policyConnectionID,
					Name:  policyConnectionID,
					Iface: policyWANName,
				},
				Owned:       true,
				Translation: translation,
			},
		},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	module := created
	if err := module.Init(ctx, env); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := module.translator.(*bpf.Translator).Close(); err != nil {
			t.Error(err)
		}
	})
	deadline := time.Now().Add(8 * time.Second)
	for {
		err := module.Reconcile(ctx, env.Log)
		if err == nil && store.Snapshot().Translation[policyConnectionID].V6.Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"NPT baseline did not become ready: %v; %+v",
				err,
				store.Snapshot().Translation,
			)
		}
		time.Sleep(25 * time.Millisecond)
	}
	return policyKernelFixture{module: module, store: store, wan: wan, ctx: ctx}
}

func policyMapBytes(t *testing.T, link netlink.Link) []byte {
	t.Helper()
	filters, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		t.Fatal(err)
	}
	for _, filter := range filters {
		attached, ok := filter.(*netlink.BpfFilter)
		if !ok || attached.Name != "mwan-npt-ingress" {
			continue
		}
		program, err := ebpf.NewProgramFromID(ebpf.ProgramID(attached.Id))
		if err != nil {
			t.Fatal(err)
		}
		defer program.Close()
		information, err := program.Info()
		if err != nil {
			t.Fatal(err)
		}
		identities, available := information.MapIDs()
		if !available {
			t.Fatal("kernel did not expose the installed NPT policy map")
		}
		for _, identity := range identities {
			policyMap, err := ebpf.NewMapFromID(identity)
			if err != nil {
				t.Fatal(err)
			}
			info, err := policyMap.Info()
			if err != nil {
				policyMap.Close()
				t.Fatal(err)
			}
			if info.Name != "policies" {
				policyMap.Close()
				continue
			}
			value, lookupErr := policyMap.LookupBytes(uint32(link.Attrs().Index))
			closeErr := policyMap.Close()
			if lookupErr != nil || closeErr != nil {
				t.Fatalf("read installed policy: lookup=%v close=%v", lookupErr, closeErr)
			}
			return value
		}
	}
	t.Fatal("installed NPT policy map is absent")
	return nil
}

func TestAppliedNPTPolicySnapshotKernel(t *testing.T) {
	fixture := newPolicyKernelFixture(t)
	before := fixture.store.Snapshot()
	pair := before.NPTPolicies[policyConnectionID]
	if before.NPTPolicyGeneration == 0 || pair.ID == 0 ||
		pair.Internal.String() != policyInternal ||
		pair.External.String() != policyExternal ||
		!slices.Equal(
			pair.SourceExceptions,
			[]netip.Addr{
				netip.MustParseAddr("fd01:203:405::2"),
				netip.MustParseAddr("fd01:203:405::3"),
			},
		) ||
		!slices.Contains(pair.DestinationExceptions, netip.MustParseAddr("2001:db8:1::1")) {
		t.Fatalf("applied NPT snapshot differs from the kernel policy: %+v", before)
	}
	kernel := policyMapBytes(t, fixture.wan)
	modified := fixture.store.Snapshot()
	modified.NPTPolicies[policyConnectionID].SourceExceptions[0] = netip.MustParseAddr(
		"fd00:dead::1",
	)
	modified.NPTPolicies[policyConnectionID].DestinationExceptions[0] = netip.MustParseAddr(
		"2001:db8:dead::1",
	)
	delete(modified.NPTPolicies, policyConnectionID)
	actual := fixture.store.Snapshot().NPTPolicies[policyConnectionID]
	if !slices.Equal(actual.SourceExceptions, pair.SourceExceptions) ||
		!slices.Equal(actual.DestinationExceptions, pair.DestinationExceptions) {
		t.Fatal("snapshot edits changed the stored exception slices")
	}
	reordered := fixture.store.Snapshot()
	pair = reordered.NPTPolicies[policyConnectionID]
	slices.Reverse(pair.SourceExceptions)
	pair.DestinationExceptions = append(pair.DestinationExceptions, pair.DestinationExceptions[0])
	reordered.NPTPolicies[policyConnectionID] = pair
	if fixture.store.SetNPTTranslation(reordered.Translation, reordered.NPTPolicies) ||
		fixture.store.Snapshot().NPTPolicyGeneration != before.NPTPolicyGeneration {
		t.Fatal("exception ordering or duplication advanced the policy generation")
	}
	if err := fixture.module.Reconcile(fixture.ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if fixture.store.Snapshot().NPTPolicyGeneration != before.NPTPolicyGeneration ||
		!bytes.Equal(kernel, policyMapBytes(t, fixture.wan)) {
		t.Fatal("an unchanged reconciliation changed applied policy semantics")
	}
}

func TestNPTPartialFailure(t *testing.T) {
	fixture := newPolicyKernelFixture(t)
	kernel := policyMapBytes(t, fixture.wan)
	rules := runNFT(t, "list", "table", "ip6", NATTableName)
	if err := fixture.module.translator.(*bpf.Translator).Close(); err != nil {
		t.Fatal(err)
	}
	fixture.module.Lock()
	fixture.module.cfg.WANs[0].Translation.NPT.AddressMappings[0].Internal = netip.MustParseAddr(
		"fd01:203:405::20",
	)
	fixture.module.Unlock()
	if err := fixture.module.Reconcile(fixture.ctx, slog.Default()); err == nil {
		t.Fatal("closed BPF descriptors unexpectedly reconciled")
	}
	if rules == runNFT(t, "list", "table", "ip6", NATTableName) {
		t.Fatal("the failure did not follow a real nftables update")
	}
	if !bytes.Equal(kernel, policyMapBytes(t, fixture.wan)) {
		t.Fatal("the failed BPF update changed its retained kernel policy")
	}
	state := fixture.store.Snapshot()
	if state.Translation[policyConnectionID].V6.Ready || len(state.NPTPolicies) != 0 {
		t.Fatalf("partial failure preserved an admissible NPT policy: %+v", state)
	}
}

func TestNPTMappingReusesAndReleasesOnlyOwnedAddresses(t *testing.T) {
	ordinary := netip.MustParsePrefix("2001:db8:1::30/128")
	fixture := newPolicyKernelFixture(
		t,
		interfaceintent.Address{
			Prefix:  ordinary,
			Purpose: interfaceintent.PurposeLocal,
		},
	)
	module := fixture.module
	edge := netip.MustParsePrefix("2001:db8:1::1/128")
	if err := netif.VerifyNPTLocalAddress(fixture.wan, edge); err != nil {
		t.Fatal(err)
	}
	module.Lock()
	policy := module.cfg.WANs[0].Translation.NPT
	policy.AddressMappings[0].Delivery = interfaceintent.DeliveryRouted
	policy.AddressMappings = append(
		policy.AddressMappings,
		config.IPv6AddressMapping{
			Name:            "reuse",
			Internal:        netip.MustParseAddr("fd01:203:405::4"),
			ExternalAddress: ordinary.Addr(),
			Direction:       config.AddressMappingInbound,
			Delivery:        interfaceintent.DeliveryLocal,
		},
	)
	module.Unlock()
	if err := module.Reconcile(fixture.ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if records := module.Env.NPTAddresses.Recorded(); len(records) != 0 {
		t.Fatalf(
			"expected the mapping to release its address and reuse the configured one, got %v",
			records,
		)
	}
	addresses, err := netlink.AddrList(fixture.wan, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if address.IP.Equal(edge.Addr().AsSlice()) {
			t.Fatalf("routed mapping still owns %s", edge)
		}
	}
	module.Lock()
	policy.AddressMappings = policy.AddressMappings[:2]
	module.Unlock()
	if err := module.Reconcile(fixture.ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if err := netif.VerifyNPTLocalAddress(fixture.wan, ordinary); err != nil {
		t.Fatal(err)
	}
	if !fixture.store.Snapshot().Translation[policyConnectionID].V6.Ready {
		t.Fatal("removing the reused mapping disabled NPTv6")
	}
}

func TestNPTPreparedExceptionsPublish(t *testing.T) {
	fixture := newPolicyKernelFixture(t)
	address := netip.MustParseAddr("2001:db8:1::40")
	before := fixture.store.Snapshot()
	kernel := policyMapBytes(t, fixture.wan)
	if err := fixture.module.Env.PrepareLocalIPv6(
		fixture.ctx,
		slog.Default(),
		policyWANName,
		[]netip.Addr{address},
	); err != nil {
		t.Fatal(err)
	}
	after := fixture.store.Snapshot()
	if after.NPTPolicyGeneration <= before.NPTPolicyGeneration ||
		bytes.Equal(kernel, policyMapBytes(t, fixture.wan)) {
		t.Fatal("local-address preparation did not publish the changed kernel policy")
	}
}

func TestNPTPreparedFailureWithdrawsPolicy(t *testing.T) {
	fixture := newPolicyKernelFixture(t)
	kernel := policyMapBytes(t, fixture.wan)
	rules := runNFT(t, "list", "table", "ip6", NATTableName)
	if err := fixture.module.translator.(*bpf.Translator).Close(); err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("2001:db8:1::50")
	if err := fixture.module.Env.PrepareLocalIPv6(
		fixture.ctx,
		slog.Default(),
		policyWANName,
		[]netip.Addr{address},
	); err == nil {
		t.Fatal("closed BPF descriptors accepted local-address preparation")
	}
	state := fixture.store.Snapshot()
	_, applied := state.NPTPolicies[policyConnectionID]
	if state.Translation[policyConnectionID].V6.Ready || applied {
		t.Error("failed local-address preparation released an admissible policy")
	}
	if rules != runNFT(t, "list", "table", "ip6", NATTableName) ||
		!bytes.Equal(kernel, policyMapBytes(t, fixture.wan)) {
		t.Fatal("failed local-address preparation changed the kernel policy")
	}
}

func TestNPTReconfigureToMasqueradeReleasesMappedAddress(t *testing.T) {
	fixture := newPolicyKernelFixture(t)
	module := fixture.module
	edge := netip.MustParsePrefix("2001:db8:1::1/128")
	if err := netif.VerifyNPTLocalAddress(fixture.wan, edge); err != nil {
		t.Fatal(err)
	}

	ordinary, err := netlink.ParseAddr("2001:db8:2::2/64")
	if err != nil {
		t.Fatal(err)
	}
	ordinary.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(fixture.wan, ordinary); err != nil {
		t.Fatal(err)
	}

	settings := module.cfg
	settings.WANs = slices.Clone(settings.WANs)
	settings.WANs[0].Translation = &config.IPv6Translation{
		Mode: config.TranslationMasquerade,
		NPT:  nil,
	}
	if err := module.Reconfigure(fixture.ctx, settings); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(fixture.ctx, slog.Default()); err != nil {
		t.Fatalf("reconcile after switching to masquerade: %v", err)
	}

	assigned, err := netlink.AddrList(fixture.wan, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(
		assigned,
		func(address netlink.Addr) bool { return address.IP.Equal(edge.Addr().AsSlice()) },
	) {
		t.Fatalf("masquerade still owns mapped address %s", edge)
	}
	if !slices.ContainsFunc(
		assigned,
		func(address netlink.Addr) bool { return address.IP.Equal(ordinary.IP) },
	) {
		t.Fatalf("release removed ordinary WAN address %s", ordinary)
	}
	if records := module.Env.NPTAddresses.Recorded(); len(records) != 0 {
		t.Fatalf("released address remains in journal: %v", records)
	}

	rendered, err := RenderTable(fixture.ctx, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`oif "policywan" ip6 saddr ::/0 masquerade`}
	if !slices.Equal(rendered.Postrouting, want) {
		t.Fatalf("postrouting rules = %v, want %v", rendered.Postrouting, want)
	}
}

const (
	renderedGuardLine     = `oif "enatt0.3242" ip6 saddr 3d06:bad:b01:201::1 ct status dnat return`
	renderedSNATLine      = `oif "enatt0.3242" ip6 saddr 3d06:bad:b01:201::1 snat to 2600:1700:2f71:c80::1`
	renderedOutboundLine  = `oif "enatt0.3242" ip6 saddr 3d06:bad:b01:200::1 snat to 2600:1700:2f71:c80::1`
	renderedDNATLine      = `iif "enatt0.3242" ip6 daddr 2600:1700:2f71:c80::1 dnat to 3d06:bad:b01:201::1`
	renderedExtraLine     = `iif "enatt0.3242" ip6 daddr 2600:1700:2f71:c85::abcd dnat to 3d06:bad:b01:200::1`
	renderedOutboundGuard = `oif "enatt0.3242" ip6 saddr 3d06:bad:b01:200::1 ct status dnat return`
)

func desiredForTest() desiredRules {
	var desired desiredRules
	desired.add(buildWANRules(wanInputForTest()))
	return desired
}

func renderFromKernel(t *testing.T) RenderedTable {
	t.Helper()
	rendered, err := RenderTable(context.Background(), slog.Default())
	if err != nil {
		t.Fatalf("RenderTable returned error: %v", err)
	}
	return rendered
}

func assertRendered(
	t *testing.T,
	got RenderedTable,
	wantPrerouting []string,
	wantPostrouting []string,
) {
	t.Helper()
	if !reflect.DeepEqual(got.Prerouting, wantPrerouting) {
		t.Fatalf("prerouting rules = %q, want %q", got.Prerouting, wantPrerouting)
	}
	if !reflect.DeepEqual(got.Postrouting, wantPostrouting) {
		t.Fatalf("postrouting rules = %q, want %q", got.Postrouting, wantPostrouting)
	}
}

func addDummyLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	return link
}

// TestNPTRulesRenderFromKernel applies rules to a real kernel and reads them
// back through the production RenderTable.
func TestNPTRulesRenderFromKernel(t *testing.T) {
	t.Run(
		"IPv6 masquerade applies and reads back",
		func(t *testing.T) {
			inIPv4Namespace(t)
			desired := desiredRules{
				Postrouting: []natRule{
					{
						Chain: chainPostrouting,
						Iface: "tertiary",
						Match: netip.MustParsePrefix("::/0"),
						Op:    opMasquerade,
					},
				},
			}
			if err := newNFTApplier().Apply(
				context.Background(),
				slog.Default(),
				desired,
			); err != nil {
				t.Fatal(err)
			}
			assertRendered(
				t,
				renderFromKernel(t),
				[]string{},
				[]string{`oif "tertiary" ip6 saddr ::/0 masquerade`},
			)
		},
	)
	t.Run(
		"applied guard, single SNAT, and DNAT rules",
		func(t *testing.T) {
			inIPv4Namespace(t)
			if err := newNFTApplier().Apply(
				context.Background(),
				slog.Default(),
				desiredForTest(),
			); err != nil {
				t.Fatal(err)
			}
			assertRendered(
				t,
				renderFromKernel(t),
				[]string{renderedDNATLine, renderedExtraLine},
				[]string{
					renderedGuardLine,
					renderedSNATLine,
					renderedOutboundGuard,
					renderedOutboundLine,
				},
			)
		},
	)

	t.Run(
		"prefix NETMAP rules replace earlier rules",
		func(t *testing.T) {
			inIPv4Namespace(t)
			apply := newNFTApplier()
			if err := apply.Apply(
				context.Background(),
				slog.Default(),
				desiredForTest(),
			); err != nil {
				t.Fatal(err)
			}
			desired := desiredRules{
				Prerouting: []natRule{
					{
						Chain: chainPrerouting,
						Iface: "enatt0",
						Match: netip.MustParsePrefix("2001:db8:a::/60"),
						Op:    opDNATPrefix,
						ToPfx: netip.MustParsePrefix("3d06:bad:b01::/60"),
					},
				},
				Postrouting: []natRule{
					{
						Chain: chainPostrouting,
						Iface: "enatt0",
						Match: netip.MustParsePrefix("3d06:bad:b01::/60"),
						Op:    opSNATPrefix,
						ToPfx: netip.MustParsePrefix("2001:db8:a::/60"),
					},
				},
			}
			if err := apply.Apply(context.Background(), slog.Default(), desired); err != nil {
				t.Fatal(err)
			}
			assertRendered(
				t,
				renderFromKernel(t),
				[]string{`iif "enatt0" ip6 daddr 2001:db8:a::/60 dnat prefix to 3d06:bad:b01::/60`},
				[]string{`oif "enatt0" ip6 saddr 3d06:bad:b01::/60 snat prefix to 2001:db8:a::/60`},
			)
		},
	)

	t.Run(
		"empty desired set clears both chains",
		func(t *testing.T) {
			inIPv4Namespace(t)
			apply := newNFTApplier()
			if err := apply.Apply(
				context.Background(),
				slog.Default(),
				desiredForTest(),
			); err != nil {
				t.Fatal(err)
			}
			if err := apply.Apply(
				context.Background(),
				slog.Default(),
				desiredRules{},
			); err != nil {
				t.Fatal(err)
			}
			assertRendered(t, renderFromKernel(t), []string{}, []string{})
			runNFT(t, "list", "chain", "ip6", NATTableName, preroutingChain)
			runNFT(t, "list", "chain", "ip6", NATTableName, postroutingChain)
		},
	)

	t.Run(
		"missing table renders empty",
		func(t *testing.T) {
			inIPv4Namespace(t)
			got := renderFromKernel(t)
			if len(got.Prerouting) != 0 || len(got.Postrouting) != 0 {
				t.Fatalf("rendered table = %#v, want no rules", got)
			}
		},
	)

	t.Run(
		"rules written by nft with interface indexes",
		func(t *testing.T) {
			inIPv4Namespace(t)
			addDummyLink(t, "enatt0")
			loadIPv4Rules(
				t,
				`table ip6 mwan_npt {
chain prerouting { type nat hook prerouting priority dstnat; policy accept;
iif "enatt0" ip6 daddr 3d06:bad:b01:2300::1 dnat to 3d06:bad:b01:201::2
iif "enatt0" ip6 daddr 3d06:bad:b01:2300::/60 dnat prefix to 3d06:bad:b01:210::/60
}
chain postrouting { type nat hook postrouting priority srcnat; policy accept;
oif "enatt0" ip6 saddr 3d06:bad:b01:201::2 ct status dnat return
oif "enatt0" ip6 saddr 3d06:bad:b01:201::2 snat to 3d06:bad:b01:2300::1
oif "enatt0" ip6 saddr 3d06:bad:b01:210::/60 snat prefix to 3d06:bad:b01:2300::/60
}
}`,
			)
			assertRendered(
				t,
				renderFromKernel(t),
				[]string{
					`iif "enatt0" ip6 daddr 3d06:bad:b01:2300::1 dnat to 3d06:bad:b01:201::2`,
					`iif "enatt0" ip6 daddr 3d06:bad:b01:2300::/60 dnat prefix to 3d06:bad:b01:210::/60`,
				},
				[]string{
					`oif "enatt0" ip6 saddr 3d06:bad:b01:201::2 ct status dnat return`,
					`oif "enatt0" ip6 saddr 3d06:bad:b01:201::2 snat to 3d06:bad:b01:2300::1`,
					`oif "enatt0" ip6 saddr 3d06:bad:b01:210::/60 snat prefix to 3d06:bad:b01:2300::/60`,
				},
			)
		},
	)

	t.Run(
		"interface index without an interface renders the number",
		func(t *testing.T) {
			inIPv4Namespace(t)
			link := addDummyLink(t, "gonewan")
			index := link.Attrs().Index
			loadIPv4Rules(
				t,
				`table ip6 mwan_npt {
chain postrouting { type nat hook postrouting priority srcnat; policy accept;
oif "gonewan" ip6 saddr 3d06:bad:b01:201::2 snat to 3d06:bad:b01:2300::1
}
}`,
			)
			if err := netlink.LinkDel(link); err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf(
				`oif "index %d" ip6 saddr 3d06:bad:b01:201::2 snat to 3d06:bad:b01:2300::1`,
				index,
			)
			got := renderFromKernel(t)
			if !reflect.DeepEqual(got.Postrouting, []string{want}) {
				t.Fatalf("postrouting rules = %q, want %q", got.Postrouting, []string{want})
			}
		},
	)

	t.Run(
		"rule from another program renders as unrecognized",
		func(t *testing.T) {
			inIPv4Namespace(t)
			loadIPv4Rules(
				t,
				`table ip6 mwan_npt {
chain prerouting { type nat hook prerouting priority dstnat; policy accept;
counter
}
chain postrouting { type nat hook postrouting priority srcnat; policy accept; }
}`,
			)
			assertRendered(
				t,
				renderFromKernel(t),
				[]string{"# unrecognized rule (1 exprs)"},
				[]string{},
			)
		},
	)

	t.Run(
		"randomized SNAT renders as unrecognized",
		func(t *testing.T) {
			inIPv4Namespace(t)
			loadIPv4Rules(
				t,
				`table ip6 mwan_npt {
chain prerouting { type nat hook prerouting priority dstnat; policy accept; }
chain postrouting { type nat hook postrouting priority srcnat; policy accept;
oifname "enatt0" ip6 saddr 3d06:bad:b01:fe::2 snat to 2600:1700:2f71:c80::1 random
}
}`,
			)
			assertRendered(
				t,
				renderFromKernel(t),
				[]string{},
				[]string{"# unrecognized rule (6 exprs)"},
			)
		},
	)
}
