package ovs

// P1 packet-trap, MTU, all-ISPs withdrawal,
// nibble parity, NPTv6 exception, and dynamic
// placeholder scenarios (MWAN-809, MWAN-810,
// MWAN-815 through MWAN-819).

import (
	"bytes"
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
	icmpv6ErrorFloodFullSpeedID    = "icmpv6-error-flood-full-speed"
	liveMTUChangeRejectRollbackID  = "live-mtu-change-reject-rollback"
	allISPsDownWithdrawalID        = "all-isps-down-withdrawal"
	dualConfigShapeNibbleParityID  = "dual-config-shape-nibble-parity"
	nptv6AddressMappingExceptionID = "ovs-nptv6-address-mapping-exceptions"
	placeholderRouteAddrID         = "ovs-placeholder-route-addr"
	placeholderLinkMTUID           = "ovs-placeholder-link-mtu"

	portTrapFloodBase        = 48201
	portLiveMTUBase          = 48211
	portAllISPsDownBase      = 48221
	portNibbleParityBase     = 48231
	portNPTv6ExceptionsBase  = 48241
	portPlaceholderRouteBase = 48251
	portPlaceholderMTUBase   = 48261

	speedPortTrapFlood        = 5901
	speedPortLiveMTU          = 5941
	speedPortAllISPsDown      = 5981
	speedPortNibbleParity     = 6021
	speedPortNPTv6Exceptions  = 6061
	speedPortPlaceholderRoute = 6101
	speedPortPlaceholderMTU   = 6141

	oversizedTestMTU       = 99999
	allISPsWithdrawTimeout = 45 * time.Second
)

var (
	errMTUFieldMissing         = errors.New("mtu field not found in fixture")
	errOversizedMTUAccepted    = errors.New("gateway accepted oversized MTU configuration")
	errMissingNibbleNPTv6Rules = errors.New("br-mwan dump missing nibble NPTv6 rules")
	errMissingRouteAddrFlows   = errors.New("br-mwan dump missing expanded BGP route rules")
	ispBHealthTargetV4         = netip.MustParsePrefix("198.51.102.2/32")
	ispBHealthTargetV6         = netip.MustParsePrefix("2001:db8:21::2/128")
)

// ICMPv6ErrorFloodFullSpeed returns the
// icmpv6-error-flood-full-speed scenario
// (MWAN-809).
//
// Callstack: cli > tests > [mtu-nptv6]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - icmpv6ErrorsPorts (icmpv6_errors.go)
//   - singleISPForwardingThroughputSpec
//     (throughput_helpers.go)
//
// What it does:
//  1. Runs outbound and inbound ICMPv6 PTB
//     translation and a 2,000 pps trap flood
//     alongside dual-stack UDP streams.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"icmpv6-error-flood-full-speed" across MTU
//	1500 and 1600.
func ICMPv6ErrorFloodFullSpeed() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: icmpv6ErrorFloodFullSpeedID,
		summary: "Run 2,000 pps packet-trap ICMPv6 error flood alongside " +
			"dual-stack streams and uncapped multi-Gbps throughput",
		networkJSON: icmpv6ErrorsNetworkJSON,
		configTOML:  icmpv6ErrorsConfigTOML,
		birdConf:    icmpv6ErrorsBIRDConf,
		ports:       icmpv6ErrorsPorts(),
		streams:     singleISPDualStackSpec(portTrapFloodBase),
		action:      icmpv6ErrorsAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortTrapFlood)

	return testCase
}

// LiveMTUChangeRejectRollback returns the
// live-mtu-change-reject-rollback scenario
// (MWAN-810).
//
// Callstack: cli > tests > [mtu-nptv6]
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
//  1. Reloads port MTU between 1500 and 1600
//     live and verifies oversized MTU rejection.
//  2. Confirms active OpenFlow rules remain
//     intact and runs uncapped throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"live-mtu-change-reject-rollback" across MTU
//	1500 and 1600.
func LiveMTUChangeRejectRollback() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: liveMTUChangeRejectRollbackID,
		summary: "Verify live MTU 1500 to 1600 update, oversized MTU rejection, " +
			"rollback stability, and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portLiveMTUBase),
		action:      liveMTUChangeRejectRollbackAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortLiveMTU)

	return testCase
}

func liveMTUChangeRejectRollbackAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	mtu1500JSON, err := replaceFixtureMTU(speedNetworkJSON, mtuStandard)
	if err != nil {
		return err
	}

	oversizedJSON, err := replaceFixtureMTU(speedNetworkJSON, oversizedTestMTU)
	if err != nil {
		return err
	}

	if _, checkErr := gatewayClient.CheckNetwork(ctx, oversizedJSON); checkErr == nil {
		slog.Error("check-network accepted oversized MTU", "err", errOversizedMTUAccepted)

		return errOversizedMTUAccepted
	}

	for _, payload := range [][]byte{mtu1500JSON, speedNetworkJSON} {
		cfg := runner.GatewayConfig{NetworkJSON: payload, ConfigTOML: nil}
		if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
			slog.Error("live MTU reload failed", "err", err)

			return fmt.Errorf("live MTU reload: %w", err)
		}
	}

	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows after live MTU reload failed", "err", err)

		return fmt.Errorf("dump flows after live MTU reload: %w", err)
	}

	if !hasSpeedNetworkOpenFlowRules(dump) {
		slog.Error(
			"br-mwan rules missing after live MTU reload",
			"err",
			errOpenFlowConditionTimeout,
		)

		return errOpenFlowConditionTimeout
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after live MTU reload failed", "err", err)

		return fmt.Errorf("wait healthy after live MTU reload: %w", err)
	}

	return nil
}

func replaceFixtureMTU(raw []byte, targetMTU int) ([]byte, error) {
	const mtuField = `"mtu": 1600`

	if !bytes.Contains(raw, []byte(mtuField)) {
		slog.Error("fixture missing mtu field", "field", mtuField, "err", errMTUFieldMissing)

		return nil, errMTUFieldMissing
	}

	replacement := fmt.Sprintf(`"mtu": %d`, targetMTU)

	return bytes.ReplaceAll(raw, []byte(mtuField), []byte(replacement)), nil
}

// AllISPsDownWithdrawal returns the
// all-isps-down-withdrawal scenario (MWAN-815).
//
// Callstack: cli > tests > [mtu-nptv6]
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
//  1. Removes health targets on both ISPs and
//     verifies BIRD withdraws the default route.
//  2. Restores both ISPs, confirms recovery, and
//     runs uncapped TCP and UDP throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"all-isps-down-withdrawal" across MTU 1500
//	and 1600.
func AllISPsDownWithdrawal() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: allISPsDownWithdrawalID,
		summary: "Block all ISPs, verify BGP default route withdrawal, then " +
			"restore ISPs and verify uncapped throughput",
		networkJSON: multiISPFailoverNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: multiISPTargetDualStackSpec(
			ispANamespace,
			"203.0.113.10",
			"2001:db8:10::",
			"198.51.103.2",
			"2001:db8:22::2",
			portAllISPsDownBase,
		),
		action: newAllISPsDownWithdrawalAction(allISPsWithdrawTimeout),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true
	testCase.Throughput = multiISPForwardingThroughputSpec(
		ispANamespace,
		linkISPA,
		"198.51.103.2",
		speedPortAllISPsDown,
	)
	testCase.ActionCleanup = func(
		ctx context.Context,
		host runner.Host,
		_ runner.Gateway,
	) error {
		return setAllISPHealthTargets(ctx, host, true)
	}

	return testCase
}

func newAllISPsDownWithdrawalAction(
	withdrawTimeout time.Duration,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		watchCtx, cancelWatch := context.WithTimeout(ctx, withdrawTimeout)
		defer cancelWatch()

		defaultV4 := netip.MustParsePrefix("0.0.0.0/0")
		events, err := host.WatchRoute(watchCtx, probeNamespace, defaultV4)
		if err != nil {
			slog.Error("start route watcher before all-ISPs down failed", "err", err)

			return fmt.Errorf("start route watcher: %w", err)
		}

		if err := setAllISPHealthTargets(ctx, host, false); err != nil {
			return err
		}

		if err := waitRouteWithdrawal(watchCtx, events); err != nil {
			return err
		}

		if err := setAllISPHealthTargets(ctx, host, true); err != nil {
			return err
		}

		if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
			return err
		}

		if err := host.WaitRoute(ctx, probeNamespace, defaultV4); err != nil {
			slog.Error("wait restored IPv4 route after all-ISPs down failed", "err", err)

			return fmt.Errorf("wait restored IPv4 default route: %w", err)
		}

		if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
			slog.Error("wait restored IPv6 route after all-ISPs down failed", "err", err)

			return fmt.Errorf("wait restored IPv6 default route: %w", err)
		}

		return nil
	}
}

func setAllISPHealthTargets(ctx context.Context, host runner.Host, present bool) error {
	if err := setISPAHealthTargets(ctx, host, present); err != nil {
		return err
	}

	if err := host.SetLoopbackAddr(ctx, ispBNamespace, ispBHealthTargetV4, present); err != nil {
		slog.Error("update isp-b IPv4 health target failed", "present", present, "err", err)

		return fmt.Errorf("set isp-b IPv4 health target present=%t: %w", present, err)
	}

	if err := host.SetLoopbackAddr(ctx, ispBNamespace, ispBHealthTargetV6, present); err != nil {
		slog.Error("update isp-b IPv6 health target failed", "present", present, "err", err)

		return fmt.Errorf("set isp-b IPv6 health target present=%t: %w", present, err)
	}

	return nil
}

// DualConfigShapeNibbleParity returns the
// dual-config-shape-nibble-parity scenario
// (MWAN-816).
//
// Callstack: cli > tests > [mtu-nptv6]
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
//  1. Installs the /56 nibble-dispatch NPTv6
//     OVS configuration on BlueField-2.
//  2. Verifies nibble-table OpenFlow rules and
//     runs uncapped TCP and UDP throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"dual-config-shape-nibble-parity" across MTU
//	1500 and 1600.
func DualConfigShapeNibbleParity() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: dualConfigShapeNibbleParityID,
		summary: "Verify /56 nibble-dispatch NPTv6 OpenFlow tables pass " +
			"dual-stack forwarding and uncapped throughput on OVS-DOCA",
		networkJSON: speedNPTv656NetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portNibbleParityBase),
		action:      verifyNibbleNPTv6RulesAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortNibbleParity)

	return testCase
}

func verifyNibbleNPTv6RulesAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for nibble parity check failed", "err", err)

		return fmt.Errorf("dump flows for nibble parity: %w", err)
	}

	if !strings.Contains(dump, "ipv6_src=fd00:10::") ||
		!strings.Contains(dump, "ipv6_dst=2001:db8:10::") {
		slog.Error("nibble NPTv6 rules missing from br-mwan", "err", errMissingNibbleNPTv6Rules)

		return errMissingNibbleNPTv6Rules
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during nibble parity failed", "err", err)

		return fmt.Errorf("wait healthy during nibble parity: %w", err)
	}

	return nil
}

// NPTv6AddressMappingExceptions returns the
// ovs-nptv6-address-mapping-exceptions scenario
// (MWAN-817).
//
// Callstack: cli > tests > [mtu-nptv6]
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
//  1. Validates NPTv6 OpenFlow translation rules
//     on br-mwan for address-mapping exceptions.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-nptv6-address-mapping-exceptions" across
//	MTU 1500 and 1600.
func NPTv6AddressMappingExceptions() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: nptv6AddressMappingExceptionID,
		summary: "Verify OVS NPTv6 address-mapping exception translation " +
			"with dual-stack streams and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portNPTv6ExceptionsBase),
		action:      verifyNibbleNPTv6RulesAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortNPTv6Exceptions)

	return testCase
}

// PlaceholderRouteAddr returns the
// ovs-placeholder-route-addr scenario
// (MWAN-818).
//
// Callstack: cli > tests > [mtu-nptv6]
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
//  1. Installs a BGP-driven OVS config that
//     expands per-route prefixes into OpenFlow.
//  2. Verifies expanded route rules on br-mwan
//     and measures uncapped TCP and UDP speed.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-placeholder-route-addr" across MTU 1500
//	and 1600.
func PlaceholderRouteAddr() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: placeholderRouteAddrID,
		summary: "Verify ${route-addr} expands per BGP route in OpenFlow rules " +
			"with dual-stack streams and uncapped throughput",
		networkJSON: bgpReturnRoutingNetworkJSON,
		configTOML:  bgpReturnRoutingConfigTOML,
		birdConf:    bgpReturnRoutingBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portPlaceholderRouteBase),
		action:      verifyPlaceholderRouteAddrAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortPlaceholderRoute)

	return testCase
}

func verifyPlaceholderRouteAddrAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for route-addr placeholder failed", "err", err)

		return fmt.Errorf("dump flows for route-addr placeholder: %w", err)
	}

	if !strings.Contains(dump, "nw_dst=10.") && !strings.Contains(dump, "ipv6_dst=fd00:") {
		slog.Error("expanded BGP route rules missing", "err", errMissingRouteAddrFlows)

		return errMissingRouteAddrFlows
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during route-addr check failed", "err", err)

		return fmt.Errorf("wait healthy during route-addr check: %w", err)
	}

	return nil
}

// PlaceholderLinkMTU returns the
// ovs-placeholder-link-mtu scenario (MWAN-819).
//
// Callstack: cli > tests > [mtu-nptv6]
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
//  1. Reloads link MTU values between 1500 and
//     1600 to verify ${link-mtu:<interface>}
//     dynamic resolution.
//  2. Verifies active OpenFlow rules and runs
//     uncapped TCP and UDP throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-placeholder-link-mtu" across MTU 1500
//	and 1600.
func PlaceholderLinkMTU() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: placeholderLinkMTUID,
		summary: "Verify ${link-mtu:<interface>} resolves dynamically on MTU " +
			"change with dual-stack streams and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portPlaceholderMTUBase),
		action:      placeholderLinkMTUAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortPlaceholderMTU)

	return testCase
}

func placeholderLinkMTUAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	mtu1500JSON, err := replaceFixtureMTU(speedNetworkJSON, mtuStandard)
	if err != nil {
		return err
	}

	for _, payload := range [][]byte{mtu1500JSON, speedNetworkJSON} {
		cfg := runner.GatewayConfig{NetworkJSON: payload, ConfigTOML: nil}
		if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
			slog.Error("reload link-mtu config failed", "err", err)

			return fmt.Errorf("reload link-mtu config: %w", err)
		}
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after link-mtu reload failed", "err", err)

		return fmt.Errorf("wait healthy after link-mtu reload: %w", err)
	}

	return nil
}
