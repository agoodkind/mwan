package ovs

// Multi-ISP failover and failback scenarios (MWAN-768) verify that dual-stack
// traffic starts on primary isp-a while both ISPs are healthy, shifts cleanly
// to backup isp-b when isp-a health probes fail, and fails back cleanly to
// isp-a after isp-a health probes recover, with zero packet loss, >= 90%
// OVS-DOCA hardware offload, and zero BGP default route withdrawal at MTU
// 1500 and 1600.
//
// Example:
//
//	Running multi-isp-failover verifies dual-stack UDP traffic on isp-a,
//	removes isp-a's health target loopbacks, waits for GetStatus to mark
//	isp-a unhealthy, and verifies Phase 2 traffic on isp-b.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/multi_isp_failover_network.json
var multiISPFailoverNetworkJSON []byte

const (
	multiISPFailoverID = "multi-isp-failover"
	multiISPFailbackID = "multi-isp-failback"

	portFailoverP1ProbeV4   = 46101
	portFailoverP1ISPV4     = 47101
	portFailoverP1ProbeV6   = 46102
	portFailoverP1ISPV6     = 47102
	portFailoverP1ProbeV6In = 46103
	portFailoverP1ISPV6In   = 47103

	portFailoverP2ProbeV4   = 46111
	portFailoverP2ISPV4     = 47111
	portFailoverP2ProbeV6   = 46112
	portFailoverP2ISPV6     = 47112
	portFailoverP2ProbeV6In = 46113
	portFailoverP2ISPV6In   = 47113

	portFailbackP1ProbeV4   = 46201
	portFailbackP1ISPV4     = 47201
	portFailbackP1ProbeV6   = 46202
	portFailbackP1ISPV6     = 47202
	portFailbackP1ProbeV6In = 46203
	portFailbackP1ISPV6In   = 47203

	portFailbackP2ProbeV4   = 46211
	portFailbackP2ISPV4     = 47211
	portFailbackP2ProbeV6   = 46212
	portFailbackP2ISPV6     = 47212
	portFailbackP2ProbeV6In = 46213
	portFailbackP2ISPV6In   = 47213
)

// MultiISPFailover returns the multi-isp-failover
// scenario definition (MWAN-768).
//
// Callstack: cli > tests > [multi-isp-failover]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - multiISPPorts (multi_isp.go)
//   - newMultiISPFailoverAction (isp_failover.go)
//
// What it does:
//  1. Installs a two-ISP OVS-DOCA config with
//     health-dependent primary (isp-a) and backup
//     (isp-b) group buckets.
//  2. Verifies Phase 1 dual-stack traffic on
//     isp-a, fails isp-a health probes on xr11,
//     and waits for GetStatus to report isp-a
//     unhealthy while isp-b remains healthy.
//  3. Verifies Phase 2 dual-stack traffic on
//     isp-b with zero loss, >= 90% offload, and
//     zero BGP default route withdrawal.
//
// Example:
//
//	The returned Test has ID "multi-isp-failover"
//	and verifies clean failover across MTU 1500
//	and 1600.
func MultiISPFailover() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          multiISPFailoverID,
		summary:     "Fail isp-a health probes and verify dual-stack failover to isp-b with >= 90% offload",
		networkJSON: multiISPFailoverNetworkJSON,
		configTOML:  dscpVLANSteeringConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: dualStackSpec{
			namePrefix:    "failover-isp-b-",
			sendNS:        probeNamespace,
			recvNS:        ispBNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("198.51.101.10"),
			ispV4:         netip.MustParseAddr("198.51.103.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
			ispV6:         netip.MustParseAddr("2001:db8:22::2"),
			portProbeV4:   portFailoverP2ProbeV4,
			portISPV4:     portFailoverP2ISPV4,
			portProbeV6:   portFailoverP2ProbeV6,
			portISPV6:     portFailoverP2ISPV6,
			portProbeV6In: portFailoverP2ProbeV6In,
			portISPV6In:   portFailoverP2ISPV6In,
		},
		action: newMultiISPFailoverAction(),
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

// MultiISPFailback returns the multi-isp-failback
// scenario definition (MWAN-768).
//
// Callstack: cli > tests > [multi-isp-failback]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - multiISPPorts (multi_isp.go)
//   - multiISPFailbackAction (isp_failover.go)
//
// What it does:
//  1. Installs the two-ISP primary/backup OVS-DOCA
//     config with both ISPs healthy.
//  2. Fails isp-a health probes, waits for
//     GetStatus to mark isp-a unhealthy, and
//     verifies traffic runs over isp-b.
//  3. Restores isp-a health probes, waits for
//     GetStatus recovery, and verifies Phase 2
//     traffic fails back to isp-a with zero loss,
//     >= 90% offload, and zero BGP withdrawal.
//
// Example:
//
//	The returned Test has ID "multi-isp-failback"
//	and verifies clean failback across MTU 1500
//	and 1600.
func MultiISPFailback() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          multiISPFailbackID,
		summary:     "Fail isp-a then restore health probes and verify dual-stack failback to isp-a with >= 90% offload",
		networkJSON: multiISPFailoverNetworkJSON,
		configTOML:  dscpVLANSteeringConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: dualStackSpec{
			namePrefix:    "failback-isp-a-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.103.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:22::2"),
			portProbeV4:   portFailbackP2ProbeV4,
			portISPV4:     portFailbackP2ISPV4,
			portProbeV6:   portFailbackP2ProbeV6,
			portISPV6:     portFailbackP2ISPV6,
			portProbeV6In: portFailbackP2ProbeV6In,
			portISPV6In:   portFailbackP2ISPV6In,
		},
		action: multiISPFailbackAction,
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func failoverPhase1ISPAStreams() []runner.Stream {
	return dualStackStreams(dualStackSpec{
		namePrefix:    "failover-isp-a-",
		sendNS:        probeNamespace,
		recvNS:        ispANamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		ispV4:         netip.MustParseAddr("198.51.103.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		ispV6:         netip.MustParseAddr("2001:db8:22::2"),
		portProbeV4:   portFailoverP1ProbeV4,
		portISPV4:     portFailoverP1ISPV4,
		portProbeV6:   portFailoverP1ProbeV6,
		portISPV6:     portFailoverP1ISPV6,
		portProbeV6In: portFailoverP1ProbeV6In,
		portISPV6In:   portFailoverP1ISPV6In,
	})
}

func failbackPhase1ISPBStreams() []runner.Stream {
	return dualStackStreams(dualStackSpec{
		namePrefix:    "failback-isp-b-",
		sendNS:        probeNamespace,
		recvNS:        ispBNamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("198.51.101.10"),
		ispV4:         netip.MustParseAddr("198.51.103.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
		ispV6:         netip.MustParseAddr("2001:db8:22::2"),
		portProbeV4:   portFailbackP1ProbeV4,
		portISPV4:     portFailbackP1ISPV4,
		portProbeV6:   portFailbackP1ProbeV6,
		portISPV6:     portFailbackP1ISPV6,
		portProbeV6In: portFailbackP1ProbeV6In,
		portISPV6In:   portFailbackP1ISPV6In,
	})
}

func newMultiISPFailoverAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	var invocation atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if invocation.Add(1) > 1 {
			if err := setISPAHealthTargets(ctx, host, true); err != nil {
				return err
			}

			if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
				slog.Error("restore isp-a before next MTU pass failed", "err", err)

				return fmt.Errorf("restore isp-a before next MTU pass: %w", err)
			}

			if err := sleepWithContext(ctx, multiISPReconcileSettle); err != nil {
				return err
			}
		}

		if err := verifyMultiISPPhaseStreams(ctx, host, failoverPhase1ISPAStreams()); err != nil {
			return err
		}

		if err := setISPAHealthTargets(ctx, host, false); err != nil {
			return err
		}

		if err := waitProviderHealth(ctx, gatewayClient, false); err != nil {
			_ = setISPAHealthTargets(context.WithoutCancel(ctx), host, true)

			return err
		}

		return nil
	}
}

func multiISPFailbackAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := setISPAHealthTargets(ctx, host, false); err != nil {
		return err
	}

	restoreNeeded := true
	defer func() {
		if restoreNeeded {
			_ = setISPAHealthTargets(context.WithoutCancel(ctx), host, true)
		}
	}()

	if err := waitProviderHealth(ctx, gatewayClient, false); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, multiISPReconcileSettle); err != nil {
		return err
	}

	if err := verifyMultiISPPhaseStreams(ctx, host, failbackPhase1ISPBStreams()); err != nil {
		return err
	}

	if err := setISPAHealthTargets(ctx, host, true); err != nil {
		return err
	}

	restoreNeeded = false

	return waitProviderHealth(ctx, gatewayClient, true)
}
