package ovs

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestCTForceAndNATRangeSpec(t *testing.T) {
	t.Parallel()

	tc := CTForceAndNATRange()
	if tc.ID != ovsCTForceAndNATRangeID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsCTForceAndNATRangeID)
	}

	if !slices.Equal(tc.MTUs, []int{mtuStandard, mtuJumbo}) {
		t.Fatalf("MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if tc.Action == nil || tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
		t.Fatalf(
			"Action=%t Offload=%+v, want non-nil Action and RequireOffloadedFlows",
			tc.Action != nil,
			tc.Offload,
		)
	}

	cfg := string(tc.Gateway.NetworkJSON)

	for _, token := range []string{
		`"force": true`,
		`"address": "203.0.113.10"`,
		`"address-end": "203.0.113.13"`,
		`"port-min": 42000`,
		`"port-max": 42127`,
		`"ipv4-dst": "203.0.113.8/29"`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}

	variants, err := buildInvalidCTRangeVariants(ovsCTForceNATRangeNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidCTRangeVariants: %v", err)
	}

	if len(variants) != 3 {
		t.Fatalf("len(variants) = %d, want 3", len(variants))
	}
}

func TestValidateConntrackNATRange(t *testing.T) {
	t.Parallel()

	minIP := netip.MustParseAddr(ctForceNATMinIP)
	maxIP := netip.MustParseAddr(ctForceNATMaxIP)

	good := strings.Join(
		[]string{
			"tcp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=24000,dport=48500),reply=(src=198.51.100.2,dst=203.0.113.10,sport=48500,dport=42001),zone=4,protoinfo=(state=ESTABLISHED)",
			"tcp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=24001,dport=48500),reply=(src=198.51.100.2,dst=203.0.113.13,sport=48500,dport=42127),zone=4,protoinfo=(state=ESTABLISHED)",
		},
		"\n",
	)
	summary, err := ValidateConntrackNATRange(
		good,
		"tcp",
		speedServerIP,
		ctForceTCPDstPort,
		2,
		minIP,
		maxIP,
		ctForceNATPortMin,
		ctForceNATPortMax,
	)
	if err != nil {
		t.Fatalf("ValidateConntrackNATRange(good) = %v, want nil", err)
	}

	if summary.MatchedEntries != 2 || summary.UniqueNATIPs != 2 ||
		summary.MinNATPort != 42001 || summary.MaxNATPort != 42127 {
		t.Fatalf("summary = %+v, unexpected fields", summary)
	}

	badPort := strings.Replace(good, "dport=42127", "dport=42128", 1)
	if _, err := ValidateConntrackNATRange(
		badPort,
		"tcp",
		speedServerIP,
		ctForceTCPDstPort,
		2,
		minIP,
		maxIP,
		ctForceNATPortMin,
		ctForceNATPortMax,
	); err == nil {
		t.Fatal("ValidateConntrackNATRange(badPort) = nil, want error")
	}

	badIP := strings.Replace(good, "dst=203.0.113.13", "dst=203.0.113.14", 1)
	if _, err := ValidateConntrackNATRange(
		badIP,
		"tcp",
		speedServerIP,
		ctForceTCPDstPort,
		2,
		minIP,
		maxIP,
		ctForceNATPortMin,
		ctForceNATPortMax,
	); err == nil {
		t.Fatal("ValidateConntrackNATRange(badIP) = nil, want error")
	}
}
