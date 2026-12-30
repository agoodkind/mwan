package ovs

// Unit tests for ovs-ct-nat-flags guard the
// embedded config tokens, post-action route watch
// flags, invalid config variant generator, and
// zone-4 conntrack range validator without needing
// BlueField-2 hardware.
//
// Example:
//
//	Changing a conntrack reply port to 43999 above
//	port-max 43255 fails TestValidateConntrackNATFlags.

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestCTNATFlagsSpec(t *testing.T) {
	t.Parallel()

	tc := CTNATFlags()
	if tc.ID != ovsCTNATFlagsID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsCTNATFlagsID)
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

	if !tc.ActionBeforeTraffic || !tc.WatchAfterAction || len(tc.Streams) == 0 {
		t.Fatalf(
			"ActionBeforeTraffic=%t WatchAfterAction=%t len(Streams)=%d, want true/true/>0",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			len(tc.Streams),
		)
	}

	cfg := string(tc.Gateway.NetworkJSON)

	for _, token := range []string{
		`"persistent": true`,
		`"random": true`,
		`"hash": true`,
		`"address": "203.0.113.10"`,
		`"address-end": "203.0.113.13"`,
		`"port-min": 43000`,
		`"port-max": 43255`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}

	variants, err := buildInvalidNATFlagsVariants(ovsCTNATFlagsNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidNATFlagsVariants: %v", err)
	}

	if len(variants) != 4 {
		t.Fatalf("len(variants) = %d, want 4", len(variants))
	}
}

func TestValidateConntrackNATFlags(t *testing.T) {
	t.Parallel()

	minIP := netip.MustParseAddr(natFlagsMinIP)
	maxIP := netip.MustParseAddr(natFlagsMaxIP)

	dump := strings.Join(
		[]string{
			"tcp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=26000,dport=48600),reply=(src=198.51.100.2,dst=203.0.113.11,sport=48600,dport=43010),zone=4,protoinfo=(state=ESTABLISHED)",
			"tcp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=26001,dport=48600),reply=(src=198.51.100.2,dst=203.0.113.11,sport=48600,dport=43099),zone=4,protoinfo=(state=ESTABLISHED)",
			"tcp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=27000,dport=48600),reply=(src=198.51.100.2,dst=203.0.113.12,sport=48600,dport=43100),zone=4,protoinfo=(state=ESTABLISHED)",
		},
		"\n",
	)

	summary, err := ValidateConntrackNATFlags(
		dump,
		"tcp",
		speedServerIP,
		natFlagsPersistentPort,
		26000,
		26031,
		2,
		minIP,
		maxIP,
		natFlagsPortMin,
		natFlagsPortMax,
	)
	if err != nil {
		t.Fatalf("ValidateConntrackNATFlags(pass0) = %v, want nil", err)
	}

	if summary.MatchedEntries != 2 || summary.UniqueNATIPs != 1 ||
		summary.MinNATPort != 43010 || summary.MaxNATPort != 43099 {
		t.Fatalf("summary = %+v, unexpected fields", summary)
	}

	badPort := strings.Replace(dump, "dport=43099", "dport=43999", 1)
	if _, err := ValidateConntrackNATFlags(
		badPort,
		"tcp",
		speedServerIP,
		natFlagsPersistentPort,
		26000,
		26031,
		2,
		minIP,
		maxIP,
		natFlagsPortMin,
		natFlagsPortMax,
	); err == nil {
		t.Fatal("ValidateConntrackNATFlags(badPort) = nil, want error")
	}
}
