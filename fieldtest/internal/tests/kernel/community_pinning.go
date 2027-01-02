package kernel

// Community pinning scenario (MWAN-846) verifies
// kernel iBGP route installation, community
// 65000:1 steering to isp-a, and shift to isp-b
// after removing the community.
//
// Example:
//
//	Running kernel-ibgp-return-community-pinning
//	verifies 10.20.0.10 and fd00:20::10 exit isp-a
//	with community 65000:1 and shift to isp-b after
//	BIRD withdraws the community.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/community_pinning_network.json
var communityPinningNetworkJSON []byte

//go:embed configs/community_pinning_bird.conf
var communityPinningBIRDConf []byte

//go:embed configs/community_unpinned_bird.conf
var communityUnpinnedBIRDConf []byte

const (
	communityPinningID       = "kernel-ibgp-return-community-pinning"
	communityPinningBasePort = 6180
	pinnedHostV4Addr         = "10.20.0.10"
	pinnedHostV6Addr         = "fd00:20::10"
	pinnedV6Prefix48         = "fd00:20::"
	portCommPinProbeV4       = 51401
	portCommPinISPV4         = 52401
	portCommPinProbeV6       = 51402
	portCommPinISPV6         = 52402
	portCommPinProbeV6In     = 51403
	portCommPinISPV6In       = 52403
	portCommUnpinProbeV4     = 51411
	portCommUnpinISPV4       = 52411
	portCommUnpinProbeV6     = 51412
	portCommUnpinISPV6       = 52412
	portCommUnpinProbeV6In   = 51413
	portCommUnpinISPV6In     = 52413
)

// IBGPReturnCommunityPinning returns the
// kernel-ibgp-return-community-pinning scenario
// definition (MWAN-846).
//
// Callstack: cli > tests > [kernel-community]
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
//     community 65000:1 and verifies kernel policy
//     steers flows to isp-a.
//  2. Reconfigures BIRD to remove community
//     65000:1 and verifies flows shift to isp-b.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-ibgp-return-community-pinning and tests
//	pinned and unpinned iBGP routing.
func IBGPReturnCommunityPinning() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          communityPinningID,
		summary:     "Verify kernel iBGP route installation, 65000:1 community pinning, and withdrawal",
		networkJSON: communityPinningNetworkJSON,
		configTOML:  nil,
		birdConf:    communityPinningBIRDConf,
		ports:       communityPinningPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "unpinned-",
			sendNS:        probeNamespace,
			recvNS:        ispBNamespace,
			probeV4:       netip.MustParseAddr(pinnedHostV4Addr),
			translatedV4:  netip.MustParseAddr(ispBV4NATAddr),
			ispV4:         netip.MustParseAddr(sharedV4Target),
			innerV6:       netip.MustParseAddr(pinnedHostV6Addr),
			innerV6Prefix: netip.MustParseAddr(pinnedV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
			ispV6:         netip.MustParseAddr(sharedV6Target),
			portProbeV4:   portCommUnpinProbeV4,
			portISPV4:     portCommUnpinISPV4,
			portProbeV6:   portCommUnpinProbeV6,
			portISPV6:     portCommUnpinISPV6,
			portProbeV6In: portCommUnpinProbeV6In,
			portISPV6In:   portCommUnpinISPV6In,
		}),
		throughput: dualStackThroughput(
			ispBNamespace,
			linkISPB,
			sharedV4Target,
			sharedV6Target,
			communityPinningBasePort,
		),
		action:              communityPinningAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreCommunityPinningBIRDCleanup,
		watchAfterAction:    false,
	})
}

func communityPinningPorts() []runner.HostPort {
	ports := multiISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == probeNamespace {
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(pinnedHostV4Addr+"/32"),
				netip.MustParsePrefix(pinnedHostV6Addr+"/128"),
			)
		}
	}

	return ports
}

func communityPinningAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	pinnedStreams := dualStackStreams(dualStackStreamSpec{
		namePrefix:    "pinned-",
		sendNS:        probeNamespace,
		recvNS:        ispANamespace,
		probeV4:       netip.MustParseAddr(pinnedHostV4Addr),
		translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
		ispV4:         netip.MustParseAddr(sharedV4Target),
		innerV6:       netip.MustParseAddr(pinnedHostV6Addr),
		innerV6Prefix: netip.MustParseAddr(pinnedV6Prefix48),
		outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
		ispV6:         netip.MustParseAddr(sharedV6Target),
		portProbeV4:   portCommPinProbeV4,
		portISPV4:     portCommPinISPV4,
		portProbeV6:   portCommPinProbeV6,
		portISPV6:     portCommPinISPV6,
		portProbeV6In: portCommPinProbeV6In,
		portISPV6In:   portCommPinISPV6In,
	})
	if err := verifyPhaseStreams(ctx, host, pinnedStreams); err != nil {
		slog.Error("community 65000:1 pinned verification failed", "err", err)

		return fmt.Errorf("community 65000:1 pinned verification: %w", err)
	}

	if err := host.ReconfigureBIRD(ctx, probeNamespace, communityUnpinnedBIRDConf); err != nil {
		slog.Error("remove community 65000:1 in BIRD failed", "err", err)

		return fmt.Errorf("remove community 65000:1 in BIRD: %w", err)
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func restoreCommunityPinningBIRDCleanup(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	if err := host.ReconfigureBIRD(ctx, probeNamespace, communityPinningBIRDConf); err != nil {
		slog.Error("restore community pinning BIRD config failed", "err", err)

		return fmt.Errorf("restore community pinning BIRD config: %w", err)
	}

	return nil
}
