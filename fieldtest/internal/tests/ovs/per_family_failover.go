package ovs

// Per-family failover scenario (MWAN-751) verifies that IPv4 and IPv6 health
// on primary isp-a fail over independently to backup isp-b. Dropping only
// isp-a's IPv6 health target shifts IPv6 traffic to isp-b while IPv4 stays on
// isp-a. Restoring IPv6 and dropping only isp-a's IPv4 health target shifts
// IPv4 traffic to isp-b while IPv6 stays on isp-a, with zero packet loss and
// >= 90% OVS-DOCA hardware offload at MTU 1500 and 1600.
//
// Example:
//
//	Running per-family-failover removes 2001:db8:20::2/128 on isp-a, waits for
//	ProviderStatuses to report isp-a IPv4 healthy and IPv6 unhealthy, verifies
//	IPv4 stays on isp-a while IPv6 uses isp-b, then restores IPv6 and repeats
//	for an IPv4-only failure.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	perFamilyFailoverID = "per-family-failover"

	portPerFamP1ProbeV4   = 46301
	portPerFamP1ISPV4     = 47301
	portPerFamP1ProbeV6   = 46302
	portPerFamP1ISPV6     = 47302
	portPerFamP1ProbeV6In = 46303
	portPerFamP1ISPV6In   = 47303

	portPerFamP2ProbeV4   = 46311
	portPerFamP2ISPV4     = 47311
	portPerFamP2ProbeV6   = 46312
	portPerFamP2ISPV6     = 47312
	portPerFamP2ProbeV6In = 46313
	portPerFamP2ISPV6In   = 47313

	portPerFamP3ProbeV4   = 46321
	portPerFamP3ISPV4     = 47321
	portPerFamP3ProbeV6   = 46322
	portPerFamP3ISPV6     = 47322
	portPerFamP3ProbeV6In = 46323
	portPerFamP3ISPV6In   = 47323
)

// PerFamilyFailover returns the per-family-failover
// scenario definition (MWAN-751).
//
// Callstack: cli > tests > [per-family-failover]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - perFamilyPhase3Streams (per_family_failover.go)
//   - newPerFamilyFailoverAction (per_family_failover.go)
//
// What it does:
//  1. Installs the two-ISP primary/backup OVS-DOCA
//     config with separate IPv4 and IPv6 health
//     conditions.
//  2. Verifies Phase 1 IPv4 and IPv6 traffic on
//     isp-a while both families are healthy.
//  3. Fails only IPv6 health on isp-a and verifies
//     IPv4 stays on isp-a while IPv6 fails over
//     to isp-b.
//  4. Restores IPv6 on isp-a, fails only IPv4
//     health on isp-a, and verifies Phase 3 IPv4
//     on isp-b with IPv6 on isp-a and >= 90%
//     offload.
//
// Example:
//
//	The returned Test has ID "per-family-failover"
//	and verifies independent IPv4 and IPv6
//	failover across MTU 1500 and 1600.
func PerFamilyFailover() runner.Test {
	return runner.Test{
		ID:          perFamilyFailoverID,
		Summary:     "Fail IPv6 then IPv4 independently on isp-a and verify per-family failover with >= 90% offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPFailoverNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        multiISPPorts(),
		BIRDConfig:   dscpVLANSteeringBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{1500, 1600},
		Streams:                  perFamilyPhase3Streams(),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newPerFamilyFailoverAction(),
		ActionBeforeTraffic:      true,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func perFamilyPhase1Streams() []runner.Stream {
	return dualStackStreams(dualStackSpec{
		namePrefix:    "perfam-p1-both-a-",
		sendNS:        probeNamespace,
		recvNS:        ispANamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		ispV4:         netip.MustParseAddr("198.51.103.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		ispV6:         netip.MustParseAddr("2001:db8:22::2"),
		portProbeV4:   portPerFamP1ProbeV4,
		portISPV4:     portPerFamP1ISPV4,
		portProbeV6:   portPerFamP1ProbeV6,
		portISPV6:     portPerFamP1ISPV6,
		portProbeV6In: portPerFamP1ProbeV6In,
		portISPV6In:   portPerFamP1ISPV6In,
	})
}

type perFamilySplitSpec struct {
	v4Prefix      string
	v6Prefix      string
	v4RecvNS      string
	v6RecvNS      string
	translatedV4  netip.Addr
	outerV6Prefix netip.Addr
	portProbeV4   uint16
	portISPV4     uint16
	portProbeV6   uint16
	portISPV6     uint16
	portProbeV6In uint16
	portISPV6In   uint16
}

func perFamilySplitStreams(spec perFamilySplitSpec) []runner.Stream {
	probeV4 := netip.MustParseAddr("10.0.0.2")
	remoteV4 := netip.MustParseAddr("198.51.103.2")
	innerV6 := netip.MustParseAddr("fd00:10::2")
	remoteV6 := netip.MustParseAddr("2001:db8:22::2")
	translatedV6 := translateNPTv648(innerV6, netip.MustParseAddr("fd00:10::"), spec.outerV6Prefix)
	v4OutName := spec.v4Prefix + "-out"

	return []runner.Stream{
		udpStream(
			v4OutName,
			probeNamespace,
			spec.v4RecvNS,
			netip.AddrPortFrom(probeV4, spec.portProbeV4),
			netip.AddrPortFrom(remoteV4, spec.portISPV4),
			netip.AddrPortFrom(spec.translatedV4, 0),
			netip.AddrPortFrom(remoteV4, spec.portISPV4),
			"",
		),
		udpStream(
			spec.v4Prefix+"-reply",
			spec.v4RecvNS,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, spec.portISPV4),
			netip.AddrPortFrom(spec.translatedV4, 0),
			netip.AddrPortFrom(remoteV4, spec.portISPV4),
			netip.AddrPortFrom(probeV4, spec.portProbeV4),
			v4OutName,
		),
		udpStream(
			spec.v6Prefix+"-out",
			probeNamespace,
			spec.v6RecvNS,
			netip.AddrPortFrom(innerV6, spec.portProbeV6),
			netip.AddrPortFrom(remoteV6, spec.portISPV6),
			netip.AddrPortFrom(translatedV6, spec.portProbeV6),
			netip.AddrPortFrom(remoteV6, spec.portISPV6),
			"",
		),
		udpStream(
			spec.v6Prefix+"-in",
			spec.v6RecvNS,
			probeNamespace,
			netip.AddrPortFrom(remoteV6, spec.portISPV6In),
			netip.AddrPortFrom(translatedV6, spec.portProbeV6In),
			netip.AddrPortFrom(remoteV6, spec.portISPV6In),
			netip.AddrPortFrom(innerV6, spec.portProbeV6In),
			"",
		),
	}
}

func perFamilyPhase2Streams() []runner.Stream {
	return perFamilySplitStreams(perFamilySplitSpec{
		v4Prefix:      "perfam-p2-v4-a",
		v6Prefix:      "perfam-p2-v6-b",
		v4RecvNS:      ispANamespace,
		v6RecvNS:      ispBNamespace,
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
		portProbeV4:   portPerFamP2ProbeV4,
		portISPV4:     portPerFamP2ISPV4,
		portProbeV6:   portPerFamP2ProbeV6,
		portISPV6:     portPerFamP2ISPV6,
		portProbeV6In: portPerFamP2ProbeV6In,
		portISPV6In:   portPerFamP2ISPV6In,
	})
}

func perFamilyPhase3Streams() []runner.Stream {
	return perFamilySplitStreams(perFamilySplitSpec{
		v4Prefix:      "perfam-p3-v4-b",
		v6Prefix:      "perfam-p3-v6-a",
		v4RecvNS:      ispBNamespace,
		v6RecvNS:      ispANamespace,
		translatedV4:  netip.MustParseAddr("198.51.101.10"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		portProbeV4:   portPerFamP3ProbeV4,
		portISPV4:     portPerFamP3ISPV4,
		portProbeV6:   portPerFamP3ProbeV6,
		portISPV6:     portPerFamP3ISPV6,
		portProbeV6In: portPerFamP3ProbeV6In,
		portISPV6In:   portPerFamP3ISPV6In,
	})
}

func newPerFamilyFailoverAction() func(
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

		restoreOnErr := true
		defer func() {
			if restoreOnErr {
				_ = setISPAHealthTargets(context.WithoutCancel(ctx), host, true)
			}
		}()

		if err := verifyMultiISPPhaseStreams(ctx, host, perFamilyPhase1Streams()); err != nil {
			return err
		}

		if err := runPerFamilyPhase2(ctx, host, gatewayClient); err != nil {
			return err
		}

		if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV4, false); err != nil {
			return err
		}

		if err := waitProviderFamilyHealth(ctx, gatewayClient, false, true); err != nil {
			return err
		}

		restoreOnErr = false

		return nil
	}
}

func runPerFamilyPhase2(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, false); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, true, false); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, multiISPReconcileSettle); err != nil {
		return err
	}

	if err := verifyMultiISPPhaseStreams(ctx, host, perFamilyPhase2Streams()); err != nil {
		return err
	}

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, true); err != nil {
		return err
	}

	if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
		return err
	}

	return sleepWithContext(ctx, multiISPReconcileSettle)
}
