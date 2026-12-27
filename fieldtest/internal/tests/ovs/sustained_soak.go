package ovs

// Sustained soak scenario (MWAN-772) runs simultaneous IPv4 NAT44 and IPv6
// NPTv6 packet streams across BlueField-2 for 600 seconds (10 minutes) at MTU
// 1500 and 1600. It verifies zero packet loss, hardware offload via
// GetCardMetrics, zero BGP default route withdrawal on the downstream router,
// and zero chip internal or hairpin out-of-buffer drops
// (dev_internal_queue_oob).
//
// Example:
//
//	Running sustained-soak sends bidirectional IPv4 NAT44 (10.0.0.2 to
//	198.51.100.2) and IPv6 NPTv6 (fd00:10::2 to 2001:db8:20::2) streams for
//	600 seconds and fails if any packet drops or OOB drop delta is non-zero.

import (
	"context"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	sustainedSoakID       = "sustained-soak"
	sustainedSoakDuration = 600 * time.Second

	portSoakProbeV4   = 46601
	portSoakISPV4     = 47601
	portSoakProbeV6   = 46602
	portSoakISPV6     = 47602
	portSoakProbeV6In = 46603
	portSoakISPV6In   = 47603
)

// SustainedSoak returns the sustained-soak
// scenario definition (MWAN-772).
//
// Callstack: cli > tests > [sustained-soak]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newSustainedSoakAction (sustained_soak.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA config on
//     BlueField-2 and starts BIRD on probe.
//  2. Runs simultaneous IPv4 NAT44 and IPv6
//     NPTv6 streams for 600 seconds at MTU 1500
//     and 1600.
//  3. Verifies zero packet loss, hardware
//     offload, zero BGP route withdrawal, and
//     zero delta_chip_internal_oob and
//     delta_hairpin_oob drops.
//
// Example:
//
//	The returned Test has ID "sustained-soak" and
//	enforces MaxChipInternalOOBDelta == 0 and
//	MaxHairpinOOBDelta == 0.
func SustainedSoak() runner.Test {
	zeroOOB := uint64(0)

	testCase := newDualStackTest(dualStackTestSpec{
		id: sustainedSoakID,
		summary: "Run 600-second simultaneous IPv4 NAT44 and IPv6 NPTv6 soak checking zero loss, " +
			"hardware offload, zero BGP route removal, and zero OOB drops",
		networkJSON: speedNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "soak-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portSoakProbeV4,
			portISPV4:     portSoakISPV4,
			portProbeV6:   portSoakProbeV6,
			portISPV6:     portSoakISPV6,
			portProbeV6In: portSoakProbeV6In,
			portISPV6In:   portSoakISPV6In,
		},
		action: newSustainedSoakAction(sustainedSoakDuration, sleepWithContext),
	})

	testCase.Offload.MaxChipInternalOOBDelta = &zeroOOB
	testCase.Offload.MaxHairpinOOBDelta = &zeroOOB

	return testCase
}

func newSustainedSoakAction(
	duration time.Duration,
	waitFn func(ctx context.Context, dur time.Duration) error,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(ctx context.Context, _ runner.Host, _ runner.Gateway) error {
		return waitFn(ctx, duration)
	}
}
