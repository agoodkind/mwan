package ovs

// BGP community removal scenario (MWAN-773) verifies that removing BGP
// community 65000:1 from an advertised prefix causes mwan-daemon to delete the
// priority-250 pinned OVS OpenFlow rules and shift dual-stack traffic from
// isp-a to the default isp-b path with hardware offload.
//
// Example:
//
//	Running bgp-community-removal sends 10.20.0.2 and fd00:20::2 traffic over
//	isp-a while community 65000:1 is attached, reloads BIRD without 65000:1,
//	verifies the pinned OpenFlow rules disappear from br-mwan, and confirms
//	traffic shifts to isp-b with zero loss and >= 90% OVS-DOCA offload.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/bgp_community_removal_network.json
var bgpCommunityRemovalNetworkJSON []byte

//go:embed configs/bgp_community_removal_bird_unpinned.conf
var bgpCommunityRemovalBIRDUnpinnedConf []byte

const (
	bgpCommunityRemovalID = "bgp-community-removal"

	portCommRemP1ProbeV4   = 46601
	portCommRemP1ISPAV4    = 47601
	portCommRemP1ProbeV6   = 46602
	portCommRemP1ISPAV6    = 47602
	portCommRemP1ProbeV6In = 46603
	portCommRemP1ISPAV6In  = 47603

	portCommRemP2ProbeV4   = 46611
	portCommRemP2ISPBV4    = 47611
	portCommRemP2ProbeV6   = 46612
	portCommRemP2ISPBV6    = 47612
	portCommRemP2ProbeV6In = 46613
	portCommRemP2ISPBV6In  = 47613
)

// BGPCommunityRemoval returns the
// bgp-community-removal scenario definition
// (MWAN-773).
//
// Callstack: cli > tests > [bgp-community-removal]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - bgpCommunityPinningPorts (community_pinning.go)
//   - newBGPCommunityRemovalAction (remove_community.go)
//
// What it does:
//  1. Installs the two-ISP OVS-DOCA config with
//     priority-250 community-pinned isp-a rules
//     and priority-150 default isp-b rules.
//  2. Verifies Phase 1 dual-stack traffic exits
//     isp-a while BIRD attaches community 65000:1.
//  3. Reloads BIRD without community 65000:1,
//     polls br-mwan until the pinned rules are
//     removed, and verifies Phase 2 traffic shifts
//     to isp-b with zero loss, >= 90% offload, and
//     zero BGP default route withdrawal at MTU
//     1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"bgp-community-removal" and verifies traffic
//	unpinning across MTU 1500 and 1600.
func BGPCommunityRemoval() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          bgpCommunityRemovalID,
		summary:     "Remove BGP community 65000:1 and verify OVS shifts traffic from isp-a to isp-b with >= 90% offload",
		networkJSON: bgpCommunityRemovalNetworkJSON,
		configTOML:  bgpCommunityPinningConfigTOML,
		birdConf:    bgpCommunityPinningBIRDConf,
		ports:       bgpCommunityPinningPorts(),
		streams: dualStackSpec{
			namePrefix:    "unpinned-isp-b-",
			sendNS:        probeNamespace,
			recvNS:        ispBNamespace,
			probeV4:       netip.MustParseAddr("10.20.0.2"),
			translatedV4:  netip.MustParseAddr("198.51.101.10"),
			ispV4:         netip.MustParseAddr("198.51.102.2"),
			innerV6:       netip.MustParseAddr("fd00:20::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:20::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
			ispV6:         netip.MustParseAddr("2001:db8:21::2"),
			portProbeV4:   portCommRemP2ProbeV4,
			portISPV4:     portCommRemP2ISPBV4,
			portProbeV6:   portCommRemP2ProbeV6,
			portISPV6:     portCommRemP2ISPBV6,
			portProbeV6In: portCommRemP2ProbeV6In,
			portISPV6In:   portCommRemP2ISPBV6In,
		},
		action: newBGPCommunityRemovalAction(defaultBGPFlowTiming()),
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func communityRemovalPhase1ISPAStreams() []runner.Stream {
	return dualStackStreams(dualStackSpec{
		namePrefix:    "pinned-isp-a-",
		sendNS:        probeNamespace,
		recvNS:        ispANamespace,
		probeV4:       netip.MustParseAddr("10.20.0.2"),
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		ispV4:         netip.MustParseAddr("198.51.100.2"),
		innerV6:       netip.MustParseAddr("fd00:20::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:20::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		ispV6:         netip.MustParseAddr("2001:db8:20::2"),
		portProbeV4:   portCommRemP1ProbeV4,
		portISPV4:     portCommRemP1ISPAV4,
		portProbeV6:   portCommRemP1ProbeV6,
		portISPV6:     portCommRemP1ISPAV6,
		portProbeV6In: portCommRemP1ProbeV6In,
		portISPV6In:   portCommRemP1ISPAV6In,
	})
}

func newBGPCommunityRemovalAction(
	timing bgpFlowTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var invocation atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if invocation.Add(1) > 1 {
			if err := host.ReconfigureBIRD(
				ctx,
				probeNamespace,
				bgpCommunityPinningBIRDConf,
			); err != nil {
				slog.Error("restore community-tagged BIRD config failed", "err", err)

				return fmt.Errorf("restore community-tagged BIRD config: %w", err)
			}
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"community-pinned isp-a and default isp-b flows installed",
			timing,
			hasPinnedAndDefaultCommunityFlows,
		); err != nil {
			return err
		}

		if err := verifyPhaseStreamsWithTiming(
			ctx,
			host,
			communityRemovalPhase1ISPAStreams(),
			timing,
		); err != nil {
			return err
		}

		if err := host.ReconfigureBIRD(
			ctx,
			probeNamespace,
			bgpCommunityRemovalBIRDUnpinnedConf,
		); err != nil {
			slog.Error("remove BGP community 65000:1 failed", "err", err)

			return fmt.Errorf("remove BGP community 65000:1: %w", err)
		}

		restoreNeeded := true
		defer func() {
			if restoreNeeded {
				_ = host.ReconfigureBIRD(
					context.WithoutCancel(ctx),
					probeNamespace,
					bgpCommunityPinningBIRDConf,
				)
			}
		}()

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"community-pinned isp-a flows removed while default isp-b flows remain",
			timing,
			hasOnlyDefaultCommunityFlows,
		); err != nil {
			return err
		}

		restoreNeeded = false

		return nil
	}
}

func hasPinnedAndDefaultCommunityFlows(dump string) bool {
	return hasOpenFlowRule(dump, "table=0,", "priority=250,", "nw_src=10.20.0.0/24") &&
		hasOpenFlowRule(dump, "table=0,", "priority=250,", "ipv6_src=fd00:20::/64") &&
		hasOpenFlowRule(dump, "table=0,", "priority=150,", "nw_src=10.20.0.0/24") &&
		hasOpenFlowRule(dump, "table=0,", "priority=150,", "ipv6_src=fd00:20::/64")
}

func hasOnlyDefaultCommunityFlows(dump string) bool {
	return !hasOpenFlowRule(dump, "table=0,", "priority=250,", "nw_src=10.20.0.0/24") &&
		!hasOpenFlowRule(dump, "table=0,", "priority=250,", "ipv6_src=fd00:20::/64") &&
		hasOpenFlowRule(dump, "table=0,", "priority=150,", "nw_src=10.20.0.0/24") &&
		hasOpenFlowRule(dump, "table=0,", "priority=150,", "ipv6_src=fd00:20::/64")
}

func verifyPhaseStreamsWithTiming(
	ctx context.Context,
	host runner.Host,
	streams []runner.Stream,
	timing bgpFlowTiming,
) error {
	ready := make(chan struct{})
	stop := make(chan struct{})

	type outcome struct {
		reports []runner.StreamReport
		err     error
	}

	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(
					"phase stream worker panicked",
					"panic",
					rec,
					"err",
					errMultiISPPhaseFailed,
				)
				done <- outcome{reports: nil, err: errMultiISPPhaseFailed}
			}
		}()

		reports, err := host.RunStreams(ctx, streams, multiISPPhaseMTU, ready, stop)
		done <- outcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case res := <-done:
		slog.Error("phase streams failed before ready", "err", res.err)

		return fmt.Errorf("phase streams failed before ready: %w", res.err)
	case <-ctx.Done():
		close(stop)
		<-done
		slog.Error("phase streams canceled", "err", ctx.Err())

		return fmt.Errorf("phase streams canceled: %w", ctx.Err())
	}

	if err := timing.after(ctx, timing.phase1Duration); err != nil {
		close(stop)
		<-done

		return err
	}

	close(stop)
	res := <-done
	if res.err != nil {
		slog.Error("phase streams failed", "err", res.err)

		return fmt.Errorf("phase streams: %w", res.err)
	}

	return checkMultiISPPhaseReports(res.reports)
}
