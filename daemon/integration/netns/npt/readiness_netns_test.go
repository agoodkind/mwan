//go:build netns

package npt

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/kernel/addresses"
	kernelnpt "goodkind.io/mwan/core/kernel/npt"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/nptv6"
	"goodkind.io/mwan/core/wanstate"
	ebpfbackend "goodkind.io/mwan/daemon/internal/backends/ebpf"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	nftbackend "goodkind.io/mwan/daemon/internal/backends/nftables"
)

func TestNPTCreatesAndRepairsOwnNATChains(t *testing.T) {
	inIPv4Namespace(t)
	apply := nftbackend.NewNPTApplier()
	for _, phase := range []string{"initial", "repeat", "after deletion"} {
		if phase == "after deletion" {
			runNFT(t, "delete", "table", "ip6", kernelnpt.NATTableName)
		}
		if err := apply.ApplyNAT(context.Background(), slog.Default(), desiredForTest()); err != nil {
			t.Fatalf("%s apply: %v", phase, err)
		}
		conn, err := nftables.New()
		if err != nil {
			t.Fatal(err)
		}
		table := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: kernelnpt.NATTableName}
		for _, wanted := range []*nftables.Chain{
			{
				Name:     kernelnpt.PreroutingChain,
				Hooknum:  nftables.ChainHookPrerouting,
				Priority: nftables.ChainPriorityNATDest,
			},
			{
				Name:     kernelnpt.PostroutingChain,
				Hooknum:  nftables.ChainHookPostrouting,
				Priority: nftables.ChainPriorityNATSource,
			},
		} {
			got, err := conn.ListChain(table, wanted.Name)
			if err != nil {
				t.Fatalf("%s %s chain: %v", phase, wanted.Name, err)
			}
			if got.Type != nftables.ChainTypeNAT || got.Hooknum == nil || got.Priority == nil ||
				*got.Hooknum != *wanted.Hooknum || *got.Priority != *wanted.Priority ||
				got.Policy == nil || *got.Policy != nftables.ChainPolicyAccept {
				t.Fatalf("%s %s chain has wrong base definition: %+v", phase, wanted.Name, got)
			}
			rules, err := conn.GetRules(table, got)
			if err != nil || len(rules) == 0 {
				t.Fatalf("%s %s rules: count=%d err=%v", phase, wanted.Name, len(rules), err)
			}
		}
	}
}

func TestNPTRejectsIncompatibleBaseChainWithoutReplacingRules(t *testing.T) {
	inIPv4Namespace(t)
	loadIPv4Rules(
		t,
		"table ip6 mwan_npt {\nchain prerouting { type nat hook prerouting priority 99; policy accept; }\nchain postrouting { type nat hook postrouting priority srcnat; policy accept; }\n}",
	)
	before := runNFT(t, "list", "table", "ip6", kernelnpt.NATTableName)
	err := nftbackend.NewNPTApplier().ApplyNAT(context.Background(), slog.Default(), desiredForTest())
	if err == nil || !strings.Contains(err.Error(), "prerouting") {
		t.Fatalf("incompatible prerouting chain error = %v", err)
	}
	if after := runNFT(t, "list", "table", "ip6", kernelnpt.NATTableName); after != before {
		t.Fatalf("failed apply changed ip6 mwan_npt table:\nbefore: %s\nafter: %s", before, after)
	}
}

func runNFT(t *testing.T, arguments ...string) string {
	t.Helper()
	output, err := exec.Command("nft", arguments...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %s: %v: %s", strings.Join(arguments, " "), err, output)
	}
	return string(output)
}

func TestMasqueradeAddressReadinessWithoutDHCPv6Lease(t *testing.T) {
	inIPv4Namespace(t)
	link := addDummyLink(t, "wan0")
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	enabled := true
	connection := interfaceintent.Connection{
		ID:    "wan0",
		Name:  "wan0",
		Owner: interfaceintent.OwnerMWAN,
		IPv6: &interfaceintent.IPv6{
			Family:   interfaceintent.Family{DHCP: &enabled},
			AutoConf: &enabled,
		},
	}
	env := &controller.Env{
		Log:         slog.Default(),
		Connections: []interfaceintent.Connection{connection},
		OwnedLinks:  &controller.OwnedLinkResults{},
	}
	env.OwnedLinks.Replace([]netstate.OwnedLinkResult{
		{
			ConnectionID: "wan0",
			Name:         "wan0",
			ActualName:   "wan0",
			IfIndex:      link.Attrs().Index,
			Status:       netstate.OwnedLinkReady,
		},
	})
	authority, err := addresses.New(addresses.Config{
		Connections: env.Connections,
		Providers: map[string]addresses.Provider{
			"wan0": {IPv6: &config.IPv6Translation{Mode: config.TranslationMasquerade}},
		},
		StateFile: filepath.Join(t.TempDir(), "state.json"),
	}, nlbackend.NewAddressBackend(nlbackend.AddressBackendDeps{
		JournalIO: nlbackend.JournalIO{
			Read:  fsbackend.NewOS().ReadFile,
			Write: fsbackend.Write,
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := authority.Init(ctx, env); err != nil {
		t.Fatal(err)
	}
	if err := authority.Reconcile(ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if env.OwnedAddresses.FamilyReady("wan0", "ipv6") {
		t.Fatal("IPv6 is ready without a usable address")
	}
	address, err := netlink.ParseAddr("2001:db8:abcd::2/64")
	if err != nil {
		t.Fatal(err)
	}
	address.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	if err := authority.Reconcile(ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if !env.OwnedAddresses.FamilyReady("wan0", "ipv6") {
		t.Fatal("IPv6 is not ready with a usable address")
	}
	if err := netlink.AddrDel(link, address); err != nil {
		t.Fatal(err)
	}
	if err := authority.Reconcile(ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if env.OwnedAddresses.FamilyReady("wan0", "ipv6") {
		t.Fatal("IPv6 remained ready after address removal")
	}
}

func TestNativeIPv6ReadinessAfterNFTFailure(t *testing.T) {
	const pre = `chain prerouting { type nat hook prerouting priority dstnat; policy accept; %s; };`
	const post = `chain postrouting { type nat hook postrouting priority 99; policy accept; %s; };`
	const dnat = `iifname "nativewan" ip6 daddr 2001:db8:1::1 dnat to fd01:203:405::2`
	const snat = `oifname "nativewan" ip6 saddr fd01:203:405::2 snat to 2001:db8:1::1`
	cases := []struct {
		name  string
		pre   string
		post  string
		ready bool
	}{
		{name: "retained-dnat", pre: fmt.Sprintf(pre, dnat), post: fmt.Sprintf(post, "")},
		{name: "missing-prerouting", post: fmt.Sprintf(post, snat)},
		{
			name: "missing-postrouting",
			pre:  fmt.Sprintf(strings.ReplaceAll(pre, "dstnat", "-99"), dnat),
		},
		{
			name:  "unrelated-dnat",
			pre:   fmt.Sprintf(pre, strings.ReplaceAll(dnat, "nativewan", "otherwan")),
			post:  fmt.Sprintf(post, ""),
			ready: true,
		},
		{
			name: "unknown-relevant-action",
			pre:  fmt.Sprintf(pre, strings.ReplaceAll(dnat, "ip6 daddr", "counter ip6 daddr")),
			post: fmt.Sprintf(post, ""),
		},
		{
			name: "unknown-unrelated-action",
			pre: fmt.Sprintf(
				pre,
				strings.ReplaceAll(
					strings.ReplaceAll(dnat, "nativewan", "otherwan"),
					"ip6 daddr",
					"counter ip6 daddr",
				),
			),
			post:  fmt.Sprintf(post, ""),
			ready: true,
		},
		{
			name: "unidentified-rule",
			pre:  fmt.Sprintf(pre, strings.ReplaceAll(dnat, `iifname "nativewan" `, "")),
			post: fmt.Sprintf(post, ""),
		},
		{
			name:  "empty-incompatible-chain",
			pre:   fmt.Sprintf(pre, ""),
			post:  fmt.Sprintf(post, ""),
			ready: true,
		},
	}
	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				inIPv4Namespace(t)
				loadIPv4Rules(t, fmt.Sprintf("table ip6 mwan_npt { %s %s }", test.pre, test.post))
				before := runNFT(t, "list", "table", "ip6", kernelnpt.NATTableName)
				wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "nativewan"}}
				if err := netlink.LinkAdd(wan); err != nil {
					t.Fatal(err)
				}
				seed, err := ebpfbackend.New()
				if err != nil {
					t.Fatal(err)
				}
				pair := nptv6.PrefixPair{
					ID:       1,
					Internal: netip.MustParsePrefix("fd01:203:405::/48"),
					External: netip.MustParsePrefix("2001:db8:1::/48"),
				}
				if _, err := seed.Reconcile([]kernelnpt.InterfacePolicy{
					{IfIndex: wan.Attrs().Index, Pairs: []nptv6.PrefixPair{pair}},
				}); err != nil {
					t.Fatal(err)
				}
				if err := seed.Close(); err != nil {
					t.Fatal(err)
				}
				assertNativeFilters(t, wan, 1)
				module, _, store, ctx := newNativeReadinessModule(t, []string{"absentlan"}, nil, nil)
				if err := module.Reconcile(ctx, slog.Default()); err == nil {
					t.Fatal("incompatible nft chain unexpectedly reconciled")
				}
				if after := runNFT(t, "list", "table", "ip6", kernelnpt.NATTableName); after != before {
					t.Fatalf("failed apply changed nft rules: before=%s after=%s", before, after)
				}
				assertNativeFilters(t, wan, 0)
				state := store.Snapshot().Translation["nativewan"].V6
				if state.Ready != test.ready {
					t.Errorf(
						"native readiness with retained nft rules = %+v, want ready=%v",
						state,
						test.ready,
					)
				}
				if !test.ready && state.Reason == "" {
					t.Error("unverified native cleanup has no reason")
				}
				runNFT(t, "delete", "table", "ip6", kernelnpt.NATTableName)
				if err := module.Reconcile(ctx, slog.Default()); err != nil {
					t.Fatal(err)
				}
				assertNativeFilters(t, wan, 0)
				rendered, err := nftbackend.RenderNPTTable(ctx, slog.Default())
				if err != nil || rendered.HasInterface("nativewan") {
					t.Fatalf("native nft cleanup: table=%+v err=%v", rendered, err)
				}
				state = store.Snapshot().Translation["nativewan"].V6
				if !state.Ready || state.Reason != "" {
					t.Fatalf("native readiness after nft/BPF cleanup = %+v", state)
				}
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				_ = module.Reconcile(canceled, slog.Default())
				if state := store.Snapshot().Translation["nativewan"].V6; state.Ready {
					t.Fatalf("unverified nft inspection reported native ready: %+v", state)
				}
			},
		)
	}
}

func TestNativeIPv6ReadinessIgnoresOtherWANPolicyError(t *testing.T) {
	inIPv4Namespace(t)
	lan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lan0"}}
	if err := netlink.LinkAdd(lan); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lan); err != nil {
		t.Fatal(err)
	}
	other := configuredNPTWAN()
	module, _, store, ctx := newNativeReadinessModule(
		t,
		[]string{"lan0"},
		[]kernelnpt.WAN{other},
		func(context.Context, *slog.Logger, string) ([]netstate.CurrentAddr, error) {
			return nil, nil
		},
	)
	if err := module.Reconcile(ctx, slog.Default()); err == nil ||
		!strings.Contains(err.Error(), "WAN interface otherwan") {
		t.Fatalf("missing WAN interface policy error = %v", err)
	}
	if state := store.Snapshot().Translation["nativewan"].V6; !state.Ready || state.Reason != "" {
		t.Fatalf("unrelated policy error blocked native readiness: %+v", state)
	}
	if state := store.Snapshot().Translation["otherwan"].V6; state.Ready {
		t.Fatalf("failed NPT policy reported ready: %+v", state)
	}
}

func TestReconcileRetainsNPTAttachmentsWhenInternalLinkIsMissing(t *testing.T) {
	inIPv4Namespace(t)
	wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "otherwan"}}
	lan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lan0"}}
	for _, link := range []netlink.Link{wan, lan} {
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}

	module, cfg, _, ctx := newNativeReadinessModule(
		t,
		[]string{"lan0"},
		[]kernelnpt.WAN{configuredNPTWAN()},
		nil,
	)
	if err := module.Reconcile(ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
	assertNativeFilters(t, wan, 1)
	assertNativeFilters(t, lan, 1)

	cfg.InternalInterfaces = append(cfg.InternalInterfaces, "absentlan")
	if err := module.Reconfigure(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(ctx, slog.Default()); err == nil ||
		!strings.Contains(err.Error(), "internal interface absentlan") {
		t.Fatalf("reconcile with absent internal link = %v", err)
	}
	assertNativeFilters(t, wan, 1)
	assertNativeFilters(t, lan, 1)
}

func configuredNPTWAN() kernelnpt.WAN {
	return kernelnpt.WAN{
		WANRef: controller.WANRef{ID: "otherwan", Name: "otherwan", Iface: "otherwan"},
		Translation: &config.IPv6Translation{
			Mode: config.TranslationNPTv6,
			NPT: &config.NPTv6Translation{
				InternalPrefix: netip.MustParsePrefix("fd01:203:405::/48"),
				ExternalSource: config.PrefixConfigured,
				ExternalPrefix: netip.MustParsePrefix("2001:db8:1::/48"),
			},
		},
	}
}

func newNativeReadinessModule(
	t *testing.T,
	internalInterfaces []string,
	other []kernelnpt.WAN,
	listAddrs func(context.Context, *slog.Logger, string) ([]netstate.CurrentAddr, error),
) (*kernelnpt.Module, kernelnpt.Config, *wanstate.Store, context.Context) {
	t.Helper()
	cfg := kernelnpt.Config{
		InternalInterfaces: internalInterfaces,
		WANs: append(
			[]kernelnpt.WAN{
				{
					WANRef:      controller.WANRef{Name: "nativewan", Iface: "nativewan"},
					Translation: &config.IPv6Translation{Mode: config.TranslationNative},
				},
			},
			other...,
		),
	}
	var translator *ebpfbackend.Translator
	created, err := kernelnpt.New(cfg, newTestNPTBackend(listAddrs, func(opened *ebpfbackend.Translator) {
		translator = opened
	}))
	if err != nil {
		t.Fatal(err)
	}
	module := created
	store := wanstate.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	env := &controller.Env{LiveState: store, Log: slog.Default()}
	if len(other) != 0 {
		connections := make([]interfaceintent.Connection, 0, len(other))
		providers := make(map[string]addresses.Provider, len(other))
		for _, wan := range other {
			connections = append(
				connections,
				interfaceintent.Connection{
					ID:    wan.ID,
					Name:  wan.Iface,
					Owner: interfaceintent.OwnerExternal,
					Roles: interfaceintent.RoleProvider,
				},
			)
			providers[wan.ID.String()] = addresses.Provider{IPv6: wan.Translation}
		}
		authority, err := addresses.New(addresses.Config{
			Connections: connections,
			Providers:   providers,
			StateFile:   filepath.Join(t.TempDir(), "addresses.json"),
		}, nlbackend.NewAddressBackend(nlbackend.AddressBackendDeps{
			JournalIO: nlbackend.JournalIO{
				Read:  fsbackend.NewOS().ReadFile,
				Write: fsbackend.Write,
			},
		}))
		if err != nil {
			t.Fatal(err)
		}
		if err := authority.Init(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	if err := module.Init(ctx, env); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if translator != nil {
			if err := translator.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	return module, cfg, store, ctx
}

func assertNativeFilters(t *testing.T, link netlink.Link, want int) {
	t.Helper()
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := netlink.FilterList(link, parent)
		if err != nil {
			t.Fatal(err)
		}
		if len(filters) != want {
			t.Fatalf("native WAN filter count = %d, want %d", len(filters), want)
		}
	}
}

func TestIPv4TranslationReadinessKernel(t *testing.T) {
	const masquerade = "oifname \"wan0\" ip saddr 192.0.2.0/24 masquerade"
	const sourceMapping = "oifname \"wan0\" ip saddr 192.0.2.10 snat to 198.51.100.10"
	const destinationMapping = "iifname \"wan0\" ip daddr 198.51.100.10 dnat to 192.0.2.10"
	cases := []struct {
		name     string
		post     string
		pre      string
		mappings bool
		ready    bool
		reason   string
		priority string
	}{
		{name: "wrong-hook-priority", post: masquerade, priority: "99", reason: "base chain"},
		{name: "masquerade", post: masquerade, ready: true},
		{
			name:   "wrong-interface",
			post:   strings.ReplaceAll(masquerade, "wan0", "wan1"),
			reason: "masquerade",
		},
		{
			name:   "wrong-source",
			post:   strings.ReplaceAll(masquerade, "192.0.2.0/24", "192.0.3.0/24"),
			reason: "masquerade",
		},
		{
			name:   "narrow-source",
			post:   strings.ReplaceAll(masquerade, "/24", "/25"),
			reason: "masquerade",
		},
		{name: "missing-masquerade", reason: "masquerade"},
		{
			name:     "static-mappings",
			post:     sourceMapping + "; " + masquerade,
			pre:      destinationMapping,
			mappings: true,
			ready:    true,
		},
		{
			name:     "missing-source-mapping",
			post:     masquerade,
			pre:      destinationMapping,
			mappings: true,
			reason:   "source mapping",
		},
		{
			name:     "shadowed-source-mapping",
			post:     masquerade + "; " + sourceMapping,
			pre:      destinationMapping,
			mappings: true,
			reason:   "overridden",
		},
		{
			name:     "missing-destination-mapping",
			post:     sourceMapping + "; " + masquerade,
			mappings: true,
			reason:   "destination mapping",
		},
		{
			name:     "wrong-destination-target",
			post:     sourceMapping + "; " + masquerade,
			pre:      strings.ReplaceAll(destinationMapping, "192.0.2.10", "192.0.2.11"),
			mappings: true,
			reason:   "destination mapping",
		},
		{
			name:     "mark-pin-and-static",
			post:     sourceMapping + "; " + masquerade,
			pre:      "iifname \"lan0\" ip saddr 192.0.2.1 udp sport 51820 udp dport 51821 ct state new meta mark set 2; " + destinationMapping,
			mappings: true,
			ready:    true,
		},
		{
			name:   "extra-predicate",
			post:   strings.ReplaceAll(masquerade, "ip saddr", "meta mark 2 ip saddr"),
			reason: "unsupported",
		},
		{name: "earlier-return", post: "return; " + masquerade, reason: "unverifiable rule"},
	}
	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				inIPv4Namespace(t)
				priority := test.priority
				if priority == "" {
					priority = "srcnat"
				}
				rules := fmt.Sprintf(
					"table ip mwan_nat { chain prerouting { type nat hook prerouting priority dstnat; policy accept; %s; }; chain postrouting { type nat hook postrouting priority %s; policy accept; %s; }; }",
					test.pre,
					priority,
					test.post,
				)
				loadIPv4Rules(t, rules)
				wan := kernelnpt.WAN{
					WANRef:        controller.WANRef{Name: "provider", Iface: "wan0"},
					TranslationV4: &config.IPv4Translation{Mode: config.TranslationNAPT44},
				}
				if test.mappings {
					wan.TranslationV4.StaticMappings = []config.StaticMapping{
						{
							Internal: netip.MustParseAddr("192.0.2.10"),
							External: netip.MustParseAddr("198.51.100.10"),
						},
					}
				}
				state := nftbackend.IPv4TranslationReadiness(
					context.Background(),
					wan,
					netip.MustParsePrefix("192.0.2.0/24"),
				)
				if state.Ready != test.ready || !strings.Contains(state.Reason, test.reason) {
					t.Fatalf(
						"readiness = %+v, want ready=%v and reason containing %q",
						state,
						test.ready,
						test.reason,
					)
				}
				loadIPv4Rules(t, "delete table ip mwan_nat")
				if actual := nftbackend.IPv4TranslationReadiness(
					context.Background(),
					wan,
					netip.MustParsePrefix("192.0.2.0/24"),
				); actual.Ready {
					t.Fatal("deleted NAT table still reports ready")
				}
				wan.TranslationV4.Mode = config.TranslationNative
				wan.TranslationV4.StaticMappings = nil
				if actual := nftbackend.IPv4TranslationReadiness(
					context.Background(),
					wan,
					netip.Prefix{},
				); !actual.Ready ||
					actual.Reason != "" {
					t.Fatalf("native without a NAT table = %+v", actual)
				}
			},
		)
	}
}

func inIPv4Namespace(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	previous, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	current, err := netns.New()
	if err != nil {
		previous.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := netns.Set(previous); err != nil {
			t.Error(err)
		}
		current.Close()
		previous.Close()
		runtime.UnlockOSThread()
	})
}

func loadIPv4Rules(t *testing.T, rules string) {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "rules.nft")
	if err := os.WriteFile(filename, []byte(rules+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("nft", "-f", filename).CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, output)
	}
}

func TestNativeIPv6WaitsForStaleTranslationCleanup(t *testing.T) {
	inIPv4Namespace(t)
	loadIPv4Rules(
		t,
		"table ip6 mwan_npt { chain prerouting { type nat hook prerouting priority dstnat; policy accept; }; chain postrouting { type nat hook postrouting priority srcnat; policy accept; }; }",
	)
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wan0"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	translator, err := ebpfbackend.New()
	if err != nil {
		t.Fatal(err)
	}
	pair := nptv6.PrefixPair{
		ID:       1,
		Internal: netip.MustParsePrefix("fd00:1::/48"),
		External: netip.MustParsePrefix("2001:db8:1::/48"),
	}
	if _, err := translator.Reconcile([]kernelnpt.InterfacePolicy{
		{IfIndex: link.Attrs().Index, Pairs: []nptv6.PrefixPair{pair}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := translator.Close(); err != nil {
		t.Fatal(err)
	}
	assertFilters := func(want int) {
		t.Helper()
		for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			filters, err := netlink.FilterList(link, parent)
			if err != nil {
				t.Fatal(err)
			}
			if len(filters) != want {
				t.Fatalf("filter count = %d, want %d", len(filters), want)
			}
		}
	}
	assertFilters(1)
	cfg := kernelnpt.Config{
		InternalInterfaces: []string{"lan0"},
		WANs: []kernelnpt.WAN{
			{
				WANRef:      controller.WANRef{Name: "native", Iface: "wan0"},
				Translation: &config.IPv6Translation{Mode: config.TranslationNative},
			},
		},
	}
	swappable := &swappableTranslator{inner: translator}
	backend := newTestNPTBackend(nil, nil)
	backend.OpenTranslator = func() (kernelnpt.EbpfTranslator, error) {
		return swappable, nil
	}
	module, err := kernelnpt.New(cfg, backend)
	if err != nil {
		t.Fatal(err)
	}
	store := wanstate.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := module.Init(ctx, &controller.Env{Log: slog.Default(), LiveState: store}); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(context.Background(), module.Log); err == nil {
		t.Fatal("closed translator unexpectedly reconciled")
	}
	if store.Snapshot().Translation["native"].V6.Ready {
		t.Fatal("native IPv6 reported ready while stale translation remained attached")
	}
	assertFilters(1)
	translator, err = ebpfbackend.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { translator.Close() })
	swappable.inner = translator
	if err := module.Reconcile(context.Background(), module.Log); err != nil {
		t.Fatal(err)
	}
	assertFilters(0)
	if !store.Snapshot().Translation["native"].V6.Ready {
		t.Fatal("native IPv6 did not become ready after stale translation cleanup")
	}
}

type swappableTranslator struct {
	inner kernelnpt.EbpfTranslator
}

func (s *swappableTranslator) Reconcile(
	policies []kernelnpt.InterfacePolicy,
) ([]kernelnpt.AttachmentState, error) {
	return s.inner.Reconcile(policies)
}

func (s *swappableTranslator) VerifyAddressRelease(
	ifIndexes []int,
	address netip.Addr,
	policies []kernelnpt.InterfacePolicy,
) error {
	return s.inner.VerifyAddressRelease(ifIndexes, address, policies)
}

func (s *swappableTranslator) Close() error {
	return s.inner.Close()
}
