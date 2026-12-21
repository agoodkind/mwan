package steering

import (
	"net/netip"
	"reflect"
	"testing"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
)

// membersForTest is three providers in two tiers with equal weights: the shape
// the gateway runs today.
func membersForTest() []Member {
	return []Member{
		{WANRef: controller.WANRef{Name: "att", Iface: "enatt0.3242"}, Mark: 1, Tier: 0, Weight: 1},
		{
			WANRef: controller.WANRef{Name: "webpass", Iface: "enwebpass0"},
			Mark:   2,
			Tier:   0,
			Weight: 1,
		},
		{
			WANRef: controller.WANRef{Name: "monkeybrains", Iface: "enmbrains0"},
			Mark:   3,
			Tier:   1,
			Weight: 1,
		},
	}
}

func TestBalancerForSpreadsTheActiveTier(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		members []Member
		health  netif.HealthStates
		want    balancer
		wantOK  bool
	}{
		{
			// Two healthy providers in the first tier, one slot each: the
			// half-and-half split the three lines in the ruleset file express.
			name:    "two equal providers in the first tier",
			members: membersForTest(),
			health: netif.HealthStates{
				"att":          netif.HealthStateHealthy,
				"webpass":      netif.HealthStateHealthy,
				"monkeybrains": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
			wantOK: true,
		},
		{
			// Weight two and weight one: three slots, two of them the heavier
			// provider's mark, assigned in ascending mark order.
			name: "unequal weights take proportional slots",
			members: []Member{
				{
					WANRef: controller.WANRef{Name: "att", Iface: "enatt0.3242"},
					Mark:   1,
					Tier:   0,
					Weight: 2,
				},
				{
					WANRef: controller.WANRef{Name: "webpass", Iface: "enwebpass0"},
					Mark:   2,
					Tier:   0,
					Weight: 1,
				},
			},
			health: netif.HealthStates{
				"att":     netif.HealthStateHealthy,
				"webpass": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 0, Modulus: 3, Slots: []uint32{1, 1, 2}},
			wantOK: true,
		},
		{
			// One healthy provider takes everything with no generator, whatever
			// its weight: there is nothing to divide.
			name:    "a lone healthy provider in the first tier",
			members: membersForTest(),
			health: netif.HealthStates{
				"att":          netif.HealthStateHealthy,
				"webpass":      netif.HealthStateUnhealthy,
				"monkeybrains": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 1, Modulus: 0, Slots: nil},
			wantOK: true,
		},
		{
			// The first tier is out, so the next tier that is not carries. It
			// holds one provider, so its mark is set outright. This is today's
			// Monkeybrains behavior.
			name:    "the fallback tier's lone provider",
			members: membersForTest(),
			health: netif.HealthStates{
				"att":          netif.HealthStateUnhealthy,
				"webpass":      netif.HealthStateUnhealthy,
				"monkeybrains": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 3, Modulus: 0, Slots: nil},
			wantOK: true,
		},
		{
			// Nothing is healthy anywhere, so no mark is assigned at all and
			// the chain is left empty.
			name:    "no healthy provider anywhere",
			members: membersForTest(),
			health: netif.HealthStates{
				"att":          netif.HealthStateUnhealthy,
				"webpass":      netif.HealthStateUnhealthy,
				"monkeybrains": netif.HealthStateUnhealthy,
			},
			want:   balancer{Mark: 0, Modulus: 0, Slots: nil},
			wantOK: false,
		},
		{
			// No verdict has been recorded, so every provider reads healthy and
			// the first tier spreads. This is the startup pass.
			name:    "no verdict recorded activates the first tier",
			members: membersForTest(),
			health:  netif.HealthStates{},
			want:    balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
			wantOK:  true,
		},
	}
	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got, ok := balancerFor(tc.members, tc.health)
				if ok != tc.wantOK {
					t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
				}

				if !ok {
					return
				}

				if !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("balancer mismatch\ngot:  %#v\nwant: %#v", got, tc.want)
				}
			},
		)
	}
}

func TestBuildRulesCoversBothFamilies(t *testing.T) {
	t.Parallel()

	assign := balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}}
	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
		Mode:     hashModeRandom,
		AssignV4: assign,
		AssignV6: assign,
	})

	want := []steerRule{
		{
			IifName: "enmwanbr0",
			Source:  netip.MustParsePrefix("10.250.250.0/29"),
			Mode:    hashModeRandom,
			Assign:  assign,
		},
		{
			IifName: "enmwanbr0",
			Source:  netip.MustParsePrefix("3d06:bad:b01::/60"),
			Mode:    hashModeRandom,
			Assign:  assign,
		},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules mismatch\ngot:  %#v\nwant: %#v", rules, want)
	}
}

func TestIPv6AssignmentsUseWANPrefixesAndInternalRoutes(t *testing.T) {
	t.Parallel()

	const (
		lan0 = "lan0"
		lan1 = "lan1"
	)
	wanA := netip.MustParsePrefix("fd00:1::/48")
	wanB := netip.MustParsePrefix("fd00:2::/48")
	connected := netip.MustParsePrefix("2001:db8:10::/64")
	downstream := netip.MustParsePrefix("2001:db8:c::/64")
	members := membersForTest()
	members[0].TranslationV6 = &config.IPv6Translation{
		NPT: &config.NPTv6Translation{InternalPrefix: wanA},
	}
	members[1].TranslationV6 = &config.IPv6Translation{
		NPT: &config.NPTv6Translation{InternalPrefix: wanB},
	}

	rules := buildRules(ruleInput{
		InternalInterfaces: []string{lan0, lan1},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			wanA:       {Dev: lan0},
			connected:  {Dev: lan0},
			downstream: {Dev: lan1, Via: "fe80::2"},
		},
		Mode:     hashModeRandom,
		AssignV6: balancer{Mark: members[0].Mark},
		Members:  members,
	})
	assignments := make(map[netip.Prefix][]string)

	for _, rule := range rules {
		if rule.DropIface == "" && rule.MatchMark == 0 && rule.Source.Addr().Is6() {
			assignments[rule.Source] = append(assignments[rule.Source], rule.IifName)
		}
	}

	want := map[netip.Prefix][]string{
		wanA:       {lan0, lan1},
		wanB:       {lan0, lan1},
		connected:  {lan0},
		downstream: {lan1},
	}
	if !reflect.DeepEqual(assignments, want) {
		t.Fatalf("IPv6 assignment interfaces = %v, want %v", assignments, want)
	}
}

func TestIPv6AssignmentsCoverInternalMultipathInterfaces(t *testing.T) {
	t.Parallel()

	source := netip.MustParsePrefix("2001:db8:c::/64")
	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"lan0", "lan1", "lan2"},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			source: {
				Dev: "lan0",
				NextHops: []netif.RouteNextHop{
					{Dev: "lan0", Via: "fe80::1"},
					{Dev: "lan1", Via: "fe80::2"},
					{Dev: "wan0", Via: "fe80::3"},
				},
			},
		},
		Mode:     hashModeRandom,
		AssignV6: balancer{Mark: 1},
	})
	var interfaces []string

	for _, rule := range rules {
		if rule.DropIface == "" && rule.Source == source {
			interfaces = append(interfaces, rule.IifName)
		}
	}

	want := []string{"lan0", "lan1"}
	if !reflect.DeepEqual(interfaces, want) {
		t.Fatalf("IPv6 assignment interfaces = %v, want %v", interfaces, want)
	}
}
