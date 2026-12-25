package steering

// These tests verify kernel inet mwan_steer filter policies for BGP
// communities, DSCP values, and ingress interfaces.
//
// Example: a policy targeting "isp1" with community "65000:1" expands into
// source-prefix mark rules before the default weighted balancer and removes
// those rules when the route is withdrawn.

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/netif"
)

func dscpPtr(value uint8) *uint8 {
	return &value
}

func TestFilterPolicyCommunityAndLargeCommunity(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.FilterPolicies = []FilterPolicy{
		{
			Name:         "pin_std",
			ConnectionID: "isp1",
			Community:    "65000:1",
		},
		{
			Name:           "pin_large",
			ConnectionID:   "webpass",
			LargeCommunity: "65000:1:100",
		},
	}

	health := netif.HealthStates{
		"isp1":         netif.HealthStateHealthy,
		"webpass":      netif.HealthStateHealthy,
		"monkeybrains": netif.HealthStateHealthy,
	}

	module, applier := newTestModule(t, cfg, health)
	module.Env.LiveState.SetLearnedRoutes([]bgp.LearnedRoute{
		{
			Family:      bgp.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.21.0.0/24"),
			Communities: []bgp.Community{{ASN: 65000, Value: 1}},
		},
		{
			Family:      bgp.LearnedRouteFamilyIPv6,
			Prefix:      netip.MustParsePrefix("fd00:21::/48"),
			Communities: []bgp.Community{{ASN: 65000, Value: 1}},
		},
		{
			Family: bgp.LearnedRouteFamilyIPv6,
			Prefix: netip.MustParsePrefix("fd00:22::/48"),
			LargeCommunities: []bgp.LargeCommunity{
				{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 100},
			},
		},
	})

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Filter rules must appear first in prerouting, before the default balancer rules.
	if len(applier.last) < 5 {
		t.Fatalf("rule count = %d, want at least 5", len(applier.last))
	}

	wantFilters := []struct {
		source string
		mark   uint32
	}{
		{source: "10.21.0.0/24", mark: 1},
		{source: "fd00:21::/48", mark: 1},
		{source: "fd00:22::/48", mark: 2},
	}
	for idx, want := range wantFilters {
		got := applier.last[idx]
		if got.IifName != "enmwanbr0" {
			t.Fatalf("filter rule[%d] iif = %q, want enmwanbr0", idx, got.IifName)
		}

		if got.Source.String() != want.source {
			t.Fatalf("filter rule[%d] source = %q, want %q", idx, got.Source, want.source)
		}

		if got.Assign.Mark != want.mark || len(got.Assign.Slots) != 0 {
			t.Fatalf("filter rule[%d] assign = %+v, want mark %d", idx, got.Assign, want.mark)
		}

		if got.MatchMark != 0 {
			t.Fatalf("filter rule[%d] match mark = %d, want 0", idx, got.MatchMark)
		}
	}

	// Rule 3 must be the first default weighted balancer rule.
	if len(applier.last[3].Assign.Slots) != 2 {
		t.Fatalf(
			"rule[3] assign = %+v, want weighted balancer after filter rules",
			applier.last[3].Assign,
		)
	}

	// Withdrawing routes must remove the generated filter mark rules.
	module.Env.LiveState.SetLearnedRoutes(nil)
	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("Reconcile after withdrawal: %v", err)
	}

	for idx, rule := range applier.last {
		if rule.DropIface != "" || rule.ReturnTraffic != 0 {
			continue
		}

		if rule.Source == netip.MustParsePrefix("10.21.0.0/24") ||
			rule.Source == netip.MustParsePrefix("fd00:21::/48") ||
			rule.Source == netip.MustParsePrefix("fd00:22::/48") {
			t.Fatalf("withdrawn route rule[%d] still present: %s", idx, rule)
		}
	}
}

func TestFilterPolicyDSCPExpressions(t *testing.T) {
	t.Parallel()

	dscpVal := uint8(10)
	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
		Mode:       hashModeRandom,
		AssignV4:   balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
		AssignV6:   balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
		Members:    membersForTest(),
		EligibleV4: map[uint32]bool{1: true, 2: true},
		EligibleV6: map[uint32]bool{1: true, 2: true},
		FilterPolicies: []FilterPolicy{
			{
				Name:         "dscp_pin",
				ConnectionID: "isp1",
				DSCP:         &dscpVal,
			},
		},
	})

	fake, app := newFakeApplier()
	if err := app.Apply(context.Background(), slog.Default(), rules); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if len(fake.rules) < 2 {
		t.Fatalf("compiled rules = %d, want at least 2", len(fake.rules))
	}

	// Rule 0: IPv4 DSCP filter (offset 1, len 1, mask 0xfc, value 10<<2).
	v4Exprs := fake.rules[0].Exprs
	assertHasNFProto(t, v4Exprs, unix.NFPROTO_IPV4)
	assertNoSourcePayload(t, v4Exprs, ipv4SaddrOffset, ipv4AddrLen)
	assertHasIPv4DSCP(t, v4Exprs, dscpVal)
	assertHasMarkZeroAndCtNew(t, v4Exprs)

	// Rule 1: IPv6 DSCP filter (offset 0, len 2, mask 0x0fc0, value 10<<6) with non-hairpin guard.
	v6Exprs := fake.rules[1].Exprs
	assertHasNFProto(t, v6Exprs, unix.NFPROTO_IPV6)
	assertNoSourcePayload(t, v6Exprs, ipv6SaddrOffset, ipv6AddrLen)
	assertHasIPv6DSCP(t, v6Exprs, dscpVal)
	assertHasMarkZeroAndCtNew(t, v6Exprs)
	assertHasNonHairpinGuard(t, v6Exprs)
}

func TestFilterPolicyInInterfaceAndCombinations(t *testing.T) {
	t.Parallel()

	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		Mode:               hashModeRandom,
		AssignV4:           balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
		AssignV6:           balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
		Members:            membersForTest(),
		EligibleV4:         map[uint32]bool{1: true, 2: true},
		EligibleV6:         map[uint32]bool{1: true, 2: true},
		FilterPolicies: []FilterPolicy{
			{
				Name:         "vlan_combo",
				ConnectionID: "webpass",
				Community:    "65000:2",
				DSCP:         dscpPtr(46),
				InInterface:  "lan0.100",
			},
			{
				Name:         "vlan_only",
				ConnectionID: "isp1",
				InInterface:  "lan0.200",
			},
		},
		LearnedRoutes: []bgp.LearnedRoute{
			{
				Family:      bgp.LearnedRouteFamilyIPv4,
				Prefix:      netip.MustParsePrefix("10.30.0.0/24"),
				Communities: []bgp.Community{{ASN: 65000, Value: 2}},
			},
		},
	})

	fake, app := newFakeApplier()
	if err := app.Apply(context.Background(), slog.Default(), rules); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Rule 0: vlan_combo on lan0.100 matching 10.30.0.0/24 and DSCP 46 -> mark 2.
	assertHasIIfName(t, fake.rules[0].Exprs, "lan0.100")
	assertHasIPv4DSCP(t, fake.rules[0].Exprs, 46)
	assertHasImmediateMark(t, fake.rules[0].Exprs, 2)

	// Rule 1 & 2: vlan_only on lan0.200 for IPv4 and IPv6 -> mark 1.
	assertHasIIfName(t, fake.rules[1].Exprs, "lan0.200")
	assertHasNFProto(t, fake.rules[1].Exprs, unix.NFPROTO_IPV4)
	assertHasImmediateMark(t, fake.rules[1].Exprs, 1)

	assertHasIIfName(t, fake.rules[2].Exprs, "lan0.200")
	assertHasNFProto(t, fake.rules[2].Exprs, unix.NFPROTO_IPV6)
	assertHasImmediateMark(t, fake.rules[2].Exprs, 1)
}

func TestFilterPolicyUnhealthyMemberFallsThrough(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.FilterPolicies = []FilterPolicy{
		{
			Name:         "pin_isp1",
			ConnectionID: "isp1",
			Community:    "65000:1",
		},
		{
			Name:         "dscp_isp1",
			ConnectionID: "isp1",
			DSCP:         dscpPtr(10),
		},
	}

	health := netif.HealthStates{
		"isp1":         netif.HealthStateUnhealthy,
		"webpass":      netif.HealthStateHealthy,
		"monkeybrains": netif.HealthStateHealthy,
	}

	module, applier := newTestModule(t, cfg, health)
	module.Env.LiveState.SetLearnedRoutes([]bgp.LearnedRoute{
		{
			Family:      bgp.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.21.0.0/24"),
			Communities: []bgp.Community{{ASN: 65000, Value: 1}},
		},
	})

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	for idx, rule := range applier.last {
		if rule.DropIface != "" || rule.ReturnTraffic != 0 {
			continue
		}

		if rule.Assign.Mark == 1 || rule.DSCP != nil ||
			rule.Source == netip.MustParsePrefix("10.21.0.0/24") {
			t.Fatalf("unhealthy target generated filter rule[%d]: %s", idx, rule)
		}
	}
}

func TestFilterPolicyReconfigureSIGHUP(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	health := netif.HealthStates{
		"isp1":         netif.HealthStateHealthy,
		"webpass":      netif.HealthStateHealthy,
		"monkeybrains": netif.HealthStateHealthy,
	}

	module, applier := newTestModule(t, cfg, health)
	module.stopMonitors = func() {}
	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	initialFirst := applier.last[0]
	if initialFirst.DSCP != nil {
		t.Fatalf("initial rule[0] unexpectedly has DSCP: %s", initialFirst)
	}

	updated := testConfig()
	updated.FilterPolicies = []FilterPolicy{
		{
			Name:         "dscp_reload",
			ConnectionID: "webpass",
			DSCP:         dscpPtr(18),
		},
	}

	if err := module.Reconfigure(t.Context(), updated); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatalf("post-reload Reconcile: %v", err)
	}

	if applier.last[0].DSCP == nil || *applier.last[0].DSCP != 18 ||
		applier.last[0].Assign.Mark != 2 {
		t.Fatalf("post-reload rule[0] = %s, want dscp 18 mark 2", applier.last[0])
	}
}

func assertHasNFProto(t *testing.T, exprs []expr.Any, want byte) {
	t.Helper()

	for i := 0; i+1 < len(exprs); i++ {
		meta, okMeta := exprs[i].(*expr.Meta)
		cmp, okCmp := exprs[i+1].(*expr.Cmp)
		if okMeta && okCmp && meta.Key == expr.MetaKeyNFPROTO &&
			bytes.Equal(cmp.Data, []byte{want}) {
			return
		}
	}

	t.Fatalf("missing nfproto %d match in %#v", want, exprs)
}

func assertNoSourcePayload(t *testing.T, exprs []expr.Any, offset, length uint32) {
	t.Helper()

	for _, e := range exprs {
		payload, ok := e.(*expr.Payload)
		if ok && payload.Base == expr.PayloadBaseNetworkHeader &&
			payload.Offset == offset && payload.Len == length {
			t.Fatalf("unexpected source address payload match at offset %d len %d", offset, length)
		}
	}
}

func assertHasIPv4DSCP(t *testing.T, exprs []expr.Any, dscp uint8) {
	t.Helper()

	for i := 0; i+2 < len(exprs); i++ {
		payload, okP := exprs[i].(*expr.Payload)
		bitwise, okB := exprs[i+1].(*expr.Bitwise)
		cmp, okC := exprs[i+2].(*expr.Cmp)
		if okP && okB && okC &&
			payload.Base == expr.PayloadBaseNetworkHeader &&
			payload.Offset == 1 && payload.Len == 1 &&
			bitwise.Len == 1 &&
			bytes.Equal(bitwise.Mask, []byte{0xfc}) &&
			bytes.Equal(bitwise.Xor, []byte{0}) &&
			cmp.Op == expr.CmpOpEq &&
			bytes.Equal(cmp.Data, []byte{dscp << 2}) {
			return
		}
	}

	t.Fatalf("missing IPv4 DSCP %d expressions in %#v", dscp, exprs)
}

func assertHasIPv6DSCP(t *testing.T, exprs []expr.Any, dscp uint8) {
	t.Helper()

	wantMask := binaryutil.BigEndian.PutUint16(0x0fc0)
	wantData := binaryutil.BigEndian.PutUint16(uint16(dscp) << 6)

	for i := 0; i+2 < len(exprs); i++ {
		payload, okP := exprs[i].(*expr.Payload)
		bitwise, okB := exprs[i+1].(*expr.Bitwise)
		cmp, okC := exprs[i+2].(*expr.Cmp)
		if okP && okB && okC &&
			payload.Base == expr.PayloadBaseNetworkHeader &&
			payload.Offset == 0 && payload.Len == 2 &&
			bitwise.Len == 2 &&
			bytes.Equal(bitwise.Mask, wantMask) &&
			bytes.Equal(bitwise.Xor, []byte{0, 0}) &&
			cmp.Op == expr.CmpOpEq &&
			bytes.Equal(cmp.Data, wantData) {
			return
		}
	}

	t.Fatalf("missing IPv6 DSCP %d expressions in %#v", dscp, exprs)
}

func assertHasIIfName(t *testing.T, exprs []expr.Any, want string) {
	t.Helper()

	for i := 0; i+1 < len(exprs); i++ {
		meta, okMeta := exprs[i].(*expr.Meta)
		cmp, okCmp := exprs[i+1].(*expr.Cmp)
		if okMeta && okCmp && meta.Key == expr.MetaKeyIIFNAME &&
			bytes.Equal(cmp.Data, ifname(want)) {
			return
		}
	}

	t.Fatalf("missing iifname %q match in %#v", want, exprs)
}

func assertHasImmediateMark(t *testing.T, exprs []expr.Any, mark uint32) {
	t.Helper()

	want := binaryutil.NativeEndian.PutUint32(mark)

	for i := 0; i+1 < len(exprs); i++ {
		imm, okImm := exprs[i].(*expr.Immediate)
		meta, okMeta := exprs[i+1].(*expr.Meta)
		if okImm && okMeta && meta.Key == expr.MetaKeyMARK && meta.SourceRegister &&
			bytes.Equal(imm.Data, want) {
			return
		}
	}

	t.Fatalf("missing immediate mark %d in %#v", mark, exprs)
}

func assertHasMarkZeroAndCtNew(t *testing.T, exprs []expr.Any) {
	t.Helper()

	if exprIndex(exprs, isMarkZeroGuard) < 0 {
		t.Fatalf("missing mark-zero guard in %#v", exprs)
	}

	if exprIndex(exprs, isCtStateGuard) < 0 {
		t.Fatalf("missing ct state new guard in %#v", exprs)
	}
}

func assertHasNonHairpinGuard(t *testing.T, exprs []expr.Any) {
	t.Helper()

	for _, e := range exprs {
		meta, ok := e.(*expr.Meta)
		if ok && meta.Key == expr.MetaKeyPRIORITY && !meta.SourceRegister {
			return
		}
	}

	t.Fatalf("missing IPv6 non-hairpin priority guard in %#v", exprs)
}
