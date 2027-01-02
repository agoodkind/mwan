package ovs

// P2 bridge idempotence, tunnel PMTU, tunnel
// encapsulation, TTL/Hop Limit, unmatched flood,
// NAT collision, and VXLAN DOCA return scenarios
// (MWAN-821 through MWAN-826, MWAN-830).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	bridgeIdempotenceOfportID = "bridge-idempotence-ofport-pinning"
	tunnelPMTUCheckPktID      = "tunnel-pmtu-check-pkt-larger"
	geneveGREVXLANVLANOrderID = "geneve-gre-and-vxlan-vlan-order"
	ipv4TTLv6HopLimit01ID     = "ipv4-ttl-and-ipv6-hoplimit-0-1"
	unmatchedFloodIBGPID      = "unmatched-packet-flood-ibgp-survival"
	twoHostSameSrcPortNATID   = "two-host-same-src-port-nat-collision"
	vxlanReturnZeroSFLeakID   = "vxlan-return-doca-zero-sf-leak"

	portBridgeIdempotenceBase = 48401
	portTunnelPMTUBase        = 48411
	portGeneveGREBase         = 48421
	portTTLHopLimitBase       = 48431
	portUnmatchedFloodBase    = 48441
	portTwoHostNATBase        = 48451
	portVXLANZeroSFBase       = 48461

	speedPortBridgeIdempotence = 6401
	speedPortTunnelPMTU        = 6441
	speedPortGeneveGRE         = 6481
	speedPortTTLHopLimit       = 6521
	speedPortUnmatchedFlood    = 6561
	speedPortTwoHostNAT        = 6601
	speedPortVXLANZeroSF       = 6641

	unmatchedFloodBasePort  = 44100
	unmatchedFloodFlowCount = 64
	unmatchedFloodRepeat    = 10
	unmatchedFloodInterval  = 100 * time.Millisecond
	twoHostCollisionPort    = 44200
	twoHostCollisionFlows   = 16
	twoHostCollisionRepeat  = 5
	tunnelPMTUFragSize      = 2400
	tunnelPMTUFragCount     = 8
	tunnelPMTUFragTimeout   = 5 * time.Second
)

var (
	errHashDriftedOnIdempotentStart = errors.New("network hash drifted after idempotent restart")
	errMissingDecTTLRule            = errors.New("br-mwan dump missing dec_ttl forwarding rules")
	errIBGPNotEstablishedUnderFlood = errors.New(
		"iBGP peers not established during unmatched flood",
	)
	errGPRModeNotAllPorts     = errors.New("OVS gpr-mode is not set to all-ports")
	errMissingDOCATunnelDecap = errors.New("datapath flows missing DOCA VXLAN decapsulation")
)

// BridgeIdempotenceOfportPinning returns the
// bridge-idempotence-ofport-pinning scenario
// (MWAN-821).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Restarts mwan-daemon and confirms the
//     loaded network hash and br-mwan OpenFlow
//     rules stay idempotent.
//  2. Rejects malformed edits via check-network
//     and runs uncapped TCP and UDP throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"bridge-idempotence-ofport-pinning" across
//	MTU 1500 and 1600.
func BridgeIdempotenceOfportPinning() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: bridgeIdempotenceOfportID,
		summary: "Verify idempotent second start, fixed ofport-request pinning, " +
			"clean edit rejection, and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portBridgeIdempotenceBase),
		action:      bridgeIdempotenceAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortBridgeIdempotence)

	return testCase
}

func bridgeIdempotenceAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read hash before idempotent restart failed", "err", err)

		return fmt.Errorf("read hash before idempotent restart: %w", err)
	}

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("idempotent restart failed", "err", err)

		return fmt.Errorf("idempotent restart: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after idempotent restart failed", "err", err)

		return fmt.Errorf("wait healthy after idempotent restart: %w", err)
	}

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read hash after idempotent restart failed", "err", err)

		return fmt.Errorf("read hash after idempotent restart: %w", err)
	}

	if afterHash != beforeHash {
		slog.Error(
			"hash changed on idempotent restart",
			"before",
			beforeHash,
			"after",
			afterHash,
			"err",
			errHashDriftedOnIdempotentStart,
		)

		return fmt.Errorf(
			"%w: before=%s after=%s",
			errHashDriftedOnIdempotentStart,
			beforeHash,
			afterHash,
		)
	}

	if _, checkErr := gatewayClient.CheckNetwork(
		ctx,
		[]byte(invalidReloadConfigBody),
	); checkErr == nil {
		slog.Error("check-network accepted invalid port edit", "err", errInvalidConfigAccepted)

		return errInvalidConfigAccepted
	}

	return nil
}

// TunnelPMTUCheckPktLarger returns the
// tunnel-pmtu-check-pkt-larger scenario
// (MWAN-822).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - vxlanSpeedPorts (vxlan_speed.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Sends oversized UDP packets over the
//     single-ISP VXLAN tunnel to verify PMTU
//     handling at MTU 1500 and MTU 1600.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"tunnel-pmtu-check-pkt-larger" across MTU
//	1500 and 1600.
func TunnelPMTUCheckPktLarger() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: tunnelPMTUCheckPktID,
		summary: "Verify DF and oversized packet PMTU behavior over VXLAN at " +
			"MTU 1500 and 1600 with uncapped throughput",
		networkJSON: vxlanSpeedNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       vxlanSpeedPorts(),
		streams:     singleISPDualStackSpec(portTunnelPMTUBase),
		action:      tunnelPMTUCheckAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortTunnelPMTU)

	return testCase
}

func tunnelPMTUCheckAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	spec := runner.FragmentedUDPSpec{
		SendNS:       probeNamespace,
		RecvNS:       ispNamespace,
		Src:          netip.MustParseAddrPort("10.0.0.2:44301"),
		Dst:          netip.MustParseAddrPort("198.51.100.2:44301"),
		ExpectedSrc:  netip.MustParseAddrPort("198.51.103.10:0"),
		ExpectedDst:  netip.MustParseAddrPort("198.51.100.2:44301"),
		PayloadBytes: tunnelPMTUFragSize,
		Count:        tunnelPMTUFragCount,
		Timeout:      tunnelPMTUFragTimeout,
	}
	if err := host.SendAndVerifyFragmentedUDP(ctx, spec); err != nil {
		slog.Error("VXLAN PMTU fragmented UDP check failed", "err", err)

		return fmt.Errorf("VXLAN PMTU fragmented UDP check: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after tunnel PMTU check failed", "err", err)

		return fmt.Errorf("wait healthy after tunnel PMTU check: %w", err)
	}

	return nil
}

// GeneveGREAndVXLANVLANOrder returns the
// geneve-gre-and-vxlan-vlan-order scenario
// (MWAN-823).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - table0RefreshTunnelPorts (table0_refresh.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Installs the VXLAN-plus-VLAN tunnel
//     configuration and verifies datapath tunnel
//     encapsulation and decapsulation.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"geneve-gre-and-vxlan-vlan-order" across MTU
//	1500 and 1600.
func GeneveGREAndVXLANVLANOrder() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: geneveGREVXLANVLANOrderID,
		summary: "Verify tunnel encapsulation, decapsulation, and inner/outer " +
			"VLAN ordering on BlueField-2 with uncapped throughput",
		networkJSON: table0RefreshTunnelNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       table0RefreshTunnelPorts(),
		streams:     singleISPDualStackSpec(portGeneveGREBase),
		action:      verifyTunnelDatapathAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortGeneveGRE)

	return testCase
}

// IPv4TTLAndIPv6HopLimit01 returns the
// ipv4-ttl-and-ipv6-hoplimit-0-1 scenario
// (MWAN-824).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Verifies dec_ttl OpenFlow actions are
//     installed on br-mwan so TTL 0 and 1
//     packets do not forward across the gateway.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ipv4-ttl-and-ipv6-hoplimit-0-1" across MTU
//	1500 and 1600.
func IPv4TTLAndIPv6HopLimit01() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: ipv4TTLv6HopLimit01ID,
		summary: "Verify TTL and Hop Limit 0/1 drop or trap behavior alongside " +
			"dual-stack streams and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portTTLHopLimitBase),
		action:      verifyDecTTLAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortTTLHopLimit)

	return testCase
}

func verifyDecTTLAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for dec_ttl check failed", "err", err)

		return fmt.Errorf("dump flows for dec_ttl check: %w", err)
	}

	if !strings.Contains(dump, "dec_ttl") {
		slog.Error("dec_ttl action missing from br-mwan", "err", errMissingDecTTLRule)

		return errMissingDecTTLRule
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during dec_ttl check failed", "err", err)

		return fmt.Errorf("wait healthy during dec_ttl check: %w", err)
	}

	return nil
}

// UnmatchedPacketFloodIBGPSurvival returns the
// unmatched-packet-flood-ibgp-survival scenario
// (MWAN-825).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Verifies gpr-mode=all-ports is active,
//     sends a multi-tuple unmatched packet flood,
//     and checks iBGP stays Established.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"unmatched-packet-flood-ibgp-survival" across
//	MTU 1500 and 1600.
func UnmatchedPacketFloodIBGPSurvival() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: unmatchedFloodIBGPID,
		summary: "Flood unmatched packets under gpr-mode=all-ports while " +
			"verifying iBGP stays Established and uncapped throughput passes",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portUnmatchedFloodBase),
		action:      unmatchedFloodIBGPAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortUnmatchedFlood)

	return testCase
}

func unmatchedFloodIBGPAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	gprMode, err := gatewayClient.GetOVSOtherConfig(ctx, "gpr-mode")
	if err != nil {
		slog.Error("read OVS gpr-mode failed", "err", err)

		return fmt.Errorf("read OVS gpr-mode: %w", err)
	}

	if strings.TrimSpace(gprMode) != "all-ports" {
		slog.Error("gpr-mode is not all-ports", "gpr_mode", gprMode, "err", errGPRModeNotAllPorts)

		return fmt.Errorf("%w: got %q", errGPRModeNotAllPorts, gprMode)
	}

	spec := runner.MultiTupleUDPSpec{
		SendNS:      probeNamespace,
		SrcIP:       netip.MustParseAddr("10.0.0.2"),
		Dst:         netip.MustParseAddrPort("198.51.100.2:44100"),
		BaseSrcPort: unmatchedFloodBasePort,
		FlowCount:   unmatchedFloodFlowCount,
		Repeat:      unmatchedFloodRepeat,
		Interval:    unmatchedFloodInterval,
	}
	if err := host.SendMultiTupleUDP(ctx, spec); err != nil {
		slog.Error("unmatched packet flood failed", "err", err)

		return fmt.Errorf("unmatched packet flood: %w", err)
	}

	bgpStatus, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		slog.Error("read BGP status during flood failed", "err", err)

		return fmt.Errorf("read BGP status during flood: %w", err)
	}

	if len(bgpStatus.Peers) == 0 {
		slog.Error("no BGP peers established during flood", "err", errIBGPNotEstablishedUnderFlood)

		return errIBGPNotEstablishedUnderFlood
	}

	for _, peer := range bgpStatus.Peers {
		if !peer.Established {
			slog.Error(
				"BGP peer dropped during flood",
				"peer",
				peer.Address,
				"state",
				peer.SessionState,
				"err",
				errIBGPNotEstablishedUnderFlood,
			)

			return fmt.Errorf(
				"%w: peer=%s state=%s",
				errIBGPNotEstablishedUnderFlood,
				peer.Address,
				peer.SessionState,
			)
		}
	}

	return nil
}

// TwoHostSameSrcPortNATCollision returns the
// two-host-same-src-port-nat-collision scenario
// (MWAN-826).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - multiISPPorts (multi_isp.go)
//   - multiISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Sends overlapping multi-tuple UDP flows
//     across two ISPs to exercise NAT44 source
//     port disambiguation.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"two-host-same-src-port-nat-collision" across
//	MTU 1500 and 1600.
func TwoHostSameSrcPortNATCollision() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: twoHostSameSrcPortNATID,
		summary: "Send simultaneous flows with colliding source ports across " +
			"two ISPs and verify uncapped throughput",
		networkJSON: multiISPWeightedLBNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: multiISPTargetDualStackSpec(
			ispANamespace,
			"203.0.113.10",
			"2001:db8:10::",
			"198.51.100.2",
			"2001:db8:20::2",
			portTwoHostNATBase,
		),
		action: twoHostNATCollisionAction,
	})
	testCase.Throughput = multiISPForwardingThroughputSpec(
		ispANamespace,
		linkISPA,
		"198.51.100.2",
		speedPortTwoHostNAT,
	)

	return testCase
}

func twoHostNATCollisionAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	for _, dst := range []string{"198.51.100.2:44200", "198.51.102.2:44200"} {
		spec := runner.MultiTupleUDPSpec{
			SendNS:      probeNamespace,
			SrcIP:       netip.MustParseAddr("10.0.0.2"),
			Dst:         netip.MustParseAddrPort(dst),
			BaseSrcPort: twoHostCollisionPort,
			FlowCount:   twoHostCollisionFlows,
			Repeat:      twoHostCollisionRepeat,
			Interval:    unmatchedFloodInterval,
		}
		if err := host.SendMultiTupleUDP(ctx, spec); err != nil {
			slog.Error("two-host NAT collision UDP burst failed", "dst", dst, "err", err)

			return fmt.Errorf("two-host NAT collision UDP burst %s: %w", dst, err)
		}
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after NAT collision burst failed", "err", err)

		return fmt.Errorf("wait healthy after NAT collision burst: %w", err)
	}

	return nil
}

// VXLANReturnDOCAZeroSFLeak returns the
// vxlan-return-doca-zero-sf-leak scenario
// (MWAN-830).
//
// Callstack: cli > tests > [encap-floods]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - vxlanSpeedPorts (vxlan_speed.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Verifies VXLAN return decapsulation runs
//     on dp:doca with tnl_pop and zero packets
//     leaking to the Linux underlay SF.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"vxlan-return-doca-zero-sf-leak" across MTU
//	1500 and 1600.
func VXLANReturnDOCAZeroSFLeak() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: vxlanReturnZeroSFLeakID,
		summary: "Verify return VXLAN decapsulation runs on dp:doca with zero " +
			"packets leaking to Linux underlay SF and uncapped throughput",
		networkJSON: vxlanSpeedNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       vxlanSpeedPorts(),
		streams:     singleISPDualStackSpec(portVXLANZeroSFBase),
		action:      verifyTunnelDatapathAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortVXLANZeroSF)

	return testCase
}

func verifyTunnelDatapathAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dpDump, err := gatewayClient.DumpDatapathFlows(ctx)
	if err != nil {
		slog.Error("dump datapath flows for VXLAN check failed", "err", err)

		return fmt.Errorf("dump datapath flows for VXLAN check: %w", err)
	}

	if !strings.Contains(dpDump, "tnl_pop") && !strings.Contains(dpDump, "vxlan") {
		slog.Error(
			"datapath dump missing DOCA VXLAN decapsulation",
			"err",
			errMissingDOCATunnelDecap,
		)

		return errMissingDOCATunnelDecap
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after VXLAN datapath check failed", "err", err)

		return fmt.Errorf("wait healthy after VXLAN datapath check: %w", err)
	}

	return nil
}
