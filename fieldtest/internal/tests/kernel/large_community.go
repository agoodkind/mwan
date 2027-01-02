package kernel

// Large community policy scenario (MWAN-857)
// verifies RFC 8092 large-community filtering
// (65000:1:100) in steering-group/policy on the
// Linux kernel dataplane.
//
// Example:
//
//	Running kernel-policy-large-community verifies
//	flows tagged with large community 65000:1:100
//	exit isp-a and shift to isp-b when removed.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/large_community_network.json
var largeCommunityNetworkJSON []byte

//go:embed configs/large_community_bird.conf
var largeCommunityBIRDConf []byte

const (
	largeCommunityID       = "kernel-policy-large-community"
	largeCommunityBasePort = 6320
	portLCommPinProbeV4    = 51901
	portLCommPinISPV4      = 52901
	portLCommPinProbeV6    = 51902
	portLCommPinISPV6      = 52902
	portLCommPinProbeV6In  = 51903
	portLCommPinISPV6In    = 52903
	portLCommUnpinProbeV4  = 51911
	portLCommUnpinISPV4    = 52911
	portLCommUnpinProbeV6  = 51912
	portLCommUnpinISPV6    = 52912
	portLCommUnpinProbe6In = 51913
	portLCommUnpinISP6In   = 52913
)

// PolicyLargeCommunity returns the
// kernel-policy-large-community scenario
// definition (MWAN-857).
//
// Callstack: cli > tests > [kernel-large-comm]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - communityPinningPorts (community_pinning.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Announces 10.20.0.0/24 and fd00:20::/64 with
//     RFC 8092 large community 65000:1:100 and
//     verifies kernel policy steers flows to isp-a.
//  2. Reconfigures BIRD to drop large community
//     65000:1:100 and verifies flows shift to isp-b.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-policy-large-community and verifies RFC
//	8092 large-community policy steering.
func PolicyLargeCommunity() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          largeCommunityID,
		summary:     "Verify RFC 8092 large-community filtering in steering-group/policy",
		networkJSON: largeCommunityNetworkJSON,
		configTOML:  nil,
		birdConf:    largeCommunityBIRDConf,
		ports:       communityPinningPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "lc-unpinned-",
			sendNS:        probeNamespace,
			recvNS:        ispBNamespace,
			probeV4:       netip.MustParseAddr(pinnedHostV4Addr),
			translatedV4:  netip.MustParseAddr(ispBV4NATAddr),
			ispV4:         netip.MustParseAddr(sharedV4Target),
			innerV6:       netip.MustParseAddr(pinnedHostV6Addr),
			innerV6Prefix: netip.MustParseAddr(pinnedV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
			ispV6:         netip.MustParseAddr(sharedV6Target),
			portProbeV4:   portLCommUnpinProbeV4,
			portISPV4:     portLCommUnpinISPV4,
			portProbeV6:   portLCommUnpinProbeV6,
			portISPV6:     portLCommUnpinISPV6,
			portProbeV6In: portLCommUnpinProbe6In,
			portISPV6In:   portLCommUnpinISP6In,
		}),
		throughput: dualStackThroughput(
			ispBNamespace,
			linkISPB,
			sharedV4Target,
			sharedV6Target,
			largeCommunityBasePort,
		),
		action:              largeCommunityAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreLargeCommunityBIRDCleanup,
		watchAfterAction:    false,
	})
}

func largeCommunityAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	phases := []struct {
		label   string
		bird    []byte
		streams []runner.Stream
	}{
		{
			label: "large-community-65000:1:100-pinned",
			bird:  nil,
			streams: dualStackStreams(dualStackStreamSpec{
				namePrefix:    "lc-pinned-",
				sendNS:        probeNamespace,
				recvNS:        ispANamespace,
				probeV4:       netip.MustParseAddr(pinnedHostV4Addr),
				translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
				ispV4:         netip.MustParseAddr(sharedV4Target),
				innerV6:       netip.MustParseAddr(pinnedHostV6Addr),
				innerV6Prefix: netip.MustParseAddr(pinnedV6Prefix48),
				outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
				ispV6:         netip.MustParseAddr(sharedV6Target),
				portProbeV4:   portLCommPinProbeV4,
				portISPV4:     portLCommPinISPV4,
				portProbeV6:   portLCommPinProbeV6,
				portISPV6:     portLCommPinISPV6,
				portProbeV6In: portLCommPinProbeV6In,
				portISPV6In:   portLCommPinISPV6In,
			}),
		},
		{
			label: "large-community-removed",
			bird:  communityUnpinnedBIRDConf,
			streams: dualStackStreams(dualStackStreamSpec{
				namePrefix:    "lc-shifted-",
				sendNS:        probeNamespace,
				recvNS:        ispBNamespace,
				probeV4:       netip.MustParseAddr(pinnedHostV4Addr),
				translatedV4:  netip.MustParseAddr(ispBV4NATAddr),
				ispV4:         netip.MustParseAddr(sharedV4Target),
				innerV6:       netip.MustParseAddr(pinnedHostV6Addr),
				innerV6Prefix: netip.MustParseAddr(pinnedV6Prefix48),
				outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
				ispV6:         netip.MustParseAddr(sharedV6Target),
				portProbeV4:   portLCommUnpinProbeV4,
				portISPV4:     portLCommUnpinISPV4,
				portProbeV6:   portLCommUnpinProbeV6,
				portISPV6:     portLCommUnpinISPV6,
				portProbeV6In: portLCommUnpinProbe6In,
				portISPV6In:   portLCommUnpinISP6In,
			}),
		},
	}

	for _, phase := range phases {
		if len(phase.bird) > 0 {
			if err := host.ReconfigureBIRD(ctx, probeNamespace, phase.bird); err != nil {
				slog.Error("reconfigure BIRD for phase failed", "phase", phase.label, "err", err)

				return fmt.Errorf("reconfigure BIRD %s: %w", phase.label, err)
			}

			if err := sleepWithContext(ctx, reconcileSettle); err != nil {
				return err
			}
		}

		if err := verifyPhaseStreams(ctx, host, phase.streams); err != nil {
			slog.Error("large community phase failed", "phase", phase.label, "err", err)

			return fmt.Errorf("large community phase %s: %w", phase.label, err)
		}
	}

	return nil
}

func restoreLargeCommunityBIRDCleanup(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	if err := host.ReconfigureBIRD(ctx, probeNamespace, largeCommunityBIRDConf); err != nil {
		slog.Error("restore large community BIRD config failed", "err", err)

		return fmt.Errorf("restore large community BIRD config: %w", err)
	}

	return nil
}
