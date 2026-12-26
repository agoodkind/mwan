package packettrap_test

import (
	"net/netip"
	"strings"
	"testing"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

func sampleOVSConfig() ovsconfig.Config {
	return ovsconfig.Config{
		Bridge: "br-test",
		PacketTrap: &ovsconfig.PacketTrapConfig{
			RateLimitPPS: 500,
			Ports: []ovsconfig.PacketTrapPort{
				{
					Connection:  "wan-b",
					EgressPort:  "trap-b-e",
					IngressPort: "trap-b-i",
				},
				{
					Connection:  "wan-a",
					EgressPort:  "trap-a-e",
					IngressPort: "trap-a-i",
				},
			},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Mappings: map[string]config.NPTv6Translation{
				"wan-a": {
					InternalPrefix: netip.MustParsePrefix("fd01:203:405::/48"),
					ExternalPrefix: netip.MustParsePrefix("2001:db8:1::/48"),
				},
				"wan-b": {
					InternalPrefix: netip.MustParsePrefix("fd01:203:406::/48"),
					ExternalPrefix: netip.MustParsePrefix("2001:db8:2:ab00::/56"),
				},
			},
		},
	}
}

func TestActiveTrapsAndMeterDerivation(t *testing.T) {
	t.Parallel()

	cfg := sampleOVSConfig()
	traps := packettrap.ActiveTraps(cfg)
	if len(traps) != 2 {
		t.Fatalf("ActiveTraps returned %d traps, want 2", len(traps))
	}

	if traps[0].Connection != "wan-a" || traps[0].MeterID != packettrap.MeterIDBase {
		t.Fatalf("first trap = %+v, want wan-a with meter %d", traps[0], packettrap.MeterIDBase)
	}

	if traps[1].Connection != "wan-b" || traps[1].MeterID != packettrap.MeterIDBase+1 {
		t.Fatalf("second trap = %+v, want wan-b with meter %d", traps[1], packettrap.MeterIDBase+1)
	}

	if traps[0].FailurePolicy != packettrap.FailurePolicyDropCountAlert {
		t.Fatalf(
			"FailurePolicy = %q, want %q",
			traps[0].FailurePolicy,
			packettrap.FailurePolicyDropCountAlert,
		)
	}

	mod, err := packettrap.MeterMod(traps[0], openflow15.MC_ADD)
	if err != nil {
		t.Fatalf("MeterMod(MC_ADD): %v", err)
	}

	wantFlags := uint16(openflow15.MF_PKTPS | openflow15.MF_STATS)
	if mod.Flags != wantFlags || mod.MeterId != packettrap.MeterIDBase {
		t.Fatalf(
			"MeterMod flags=%#x id=%d, want flags=%#x id=%d",
			mod.Flags,
			mod.MeterId,
			wantFlags,
			packettrap.MeterIDBase,
		)
	}

	if len(mod.MeterBands) != 1 {
		t.Fatalf("MeterMod bands = %d, want 1", len(mod.MeterBands))
	}

	band, ok := mod.MeterBands[0].(*openflow15.MeterBandDrop)
	if !ok || band.Rate != 500 {
		t.Fatalf("MeterMod band = %#v, want MeterBandDrop rate 500", mod.MeterBands[0])
	}
}

func TestInterceptAndReturnRules(t *testing.T) {
	t.Parallel()

	traps := packettrap.ActiveTraps(sampleOVSConfig())
	ports := map[string]uint32{
		"trap-a-e": 4,
		"trap-a-i": 5,
	}

	intercepts, err := packettrap.InterceptRules(traps[0], ports, 252)
	if err != nil {
		t.Fatalf("InterceptRules: %v", err)
	}

	if len(intercepts) != 8 {
		t.Fatalf("InterceptRules count = %d, want 8 (4 outbound + 4 inbound)", len(intercepts))
	}

	for _, rule := range intercepts {
		if !strings.Contains(rule.Match, "icmp6,icmpv6_type=") {
			t.Errorf("unexpected intercept match %q", rule.Match)
		}

		if !strings.Contains(rule.Actions, "meter:1000,") {
			t.Errorf("intercept actions %q missing rate-limit meter", rule.Actions)
		}
	}

	returns, err := packettrap.ReturnRules(traps[0], ports, 4094)
	if err != nil {
		t.Fatalf("ReturnRules: %v", err)
	}

	if len(returns) != 2 {
		t.Fatalf("ReturnRules count = %d, want 2", len(returns))
	}

	if returns[0].Match != "ipv6,in_port=5,dl_vlan=4094" ||
		returns[1].Match != "ipv6,in_port=4,dl_vlan=4094" {
		t.Fatalf("unexpected return matches: %+v", returns)
	}
}

func TestFirewallPermitDerivationAndStatus(t *testing.T) {
	t.Parallel()

	traps := packettrap.ActiveTraps(sampleOVSConfig())
	baseline := &firewall.BaselineConfig{
		KnownInterfaces: []string{"pc-lan"},
	}

	packettrap.ApplyBaselinePermits(baseline, traps)
	packettrap.ApplyBaselinePermits(baseline, traps)

	if len(baseline.LocalPermits) != 4 {
		t.Fatalf("LocalPermits count = %d, want 4", len(baseline.LocalPermits))
	}

	if len(baseline.KnownInterfaces) != 5 {
		t.Fatalf("KnownInterfaces count = %d, want 5", len(baseline.KnownInterfaces))
	}

	statuses := packettrap.BuildStatus(
		traps,
		map[uint32]packettrap.Counters{
			packettrap.MeterIDBase: {PacketCount: 7, DroppedPackets: 1},
		},
	)
	if len(statuses) != 2 || statuses[0].Counters.PacketCount != 7 ||
		statuses[0].Counters.DroppedPackets != 1 {
		t.Fatalf("unexpected trap statuses: %+v", statuses)
	}
}
