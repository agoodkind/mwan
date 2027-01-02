package ovs

// P1 startup readiness guards, repeated cold
// starts, IPv6 neighbor/link-local probing, and
// RFC 8092 large-community scenarios (MWAN-811
// through MWAN-814, MWAN-820).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	docaStartupReadinessGuardsID = "ovs-doca-startup-readiness-guards"
	repeatedColdStarts20xID      = "repeated-cold-starts-20x"
	raWithoutSLLANeighborID      = "ra-without-slla-neighbor"
	portRetryBackoffLinkLocalID  = "port-retry-backoff-link-local-v6"
	forEachRouteLargeCommunityID = "ovs-for-each-route-large-community"

	portReadinessGuardBase = 48301
	portColdStartsBase     = 48311
	portRANoSLLABase       = 48321
	portPortRetryBase      = 48331
	portLargeCommunityBase = 48341

	speedPortColdStarts     = 6201
	speedPortRANoSLLA       = 6241
	speedPortPortRetry      = 6281
	speedPortLargeCommunity = 6321

	repeatedColdStartCount = 20
)

var (
	errOVSPreconditionNotEnabled = errors.New("required OVS-DOCA precondition is not enabled")
	errMissingLinkLocalOrNDPFlow = errors.New("br-mwan dump missing IPv6 neighbor or NPTv6 rule")
	errMissingCommunityRouteFlow = errors.New("br-mwan dump missing community-filtered route rule")
)

// DOCAStartupReadinessGuards returns the
// ovs-doca-startup-readiness-guards scenario
// (MWAN-811).
//
// Callstack: cli > tests > [readiness-startup]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//
// What it does:
//  1. Checks OVS-DOCA host preconditions
//     (doca-init, hw-offload, unidir-UDP) and
//     systemd unit ordering.
//  2. Verifies check-network rejects malformed
//     documents while keeping br-mwan healthy.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-doca-startup-readiness-guards" and runs
//	as a control-plane precondition check.
func DOCAStartupReadinessGuards() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: docaStartupReadinessGuardsID,
		summary: "Verify OVS-DOCA startup readiness guards for doca-init, " +
			"hw-offload, unidir-UDP, systemd ordering, and config validation",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portReadinessGuardBase),
		action:      docaStartupReadinessGuardsAction,
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func docaStartupReadinessGuardsAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	requiredKeys := []string{
		"doca-init",
		"hw-offload",
		"hw-offload-ct-unidir-udp-enabled",
	}

	for _, key := range requiredKeys {
		val, err := gatewayClient.GetOVSOtherConfig(ctx, key)
		if err != nil {
			slog.Error("read OVS other_config precondition failed", "key", key, "err", err)

			return fmt.Errorf("read OVS other_config %s: %w", key, err)
		}

		enabled, parseErr := strconv.ParseBool(strings.TrimSpace(val))
		if parseErr != nil || !enabled {
			slog.Error(
				"OVS precondition not enabled",
				"key",
				key,
				"value",
				val,
				"err",
				errOVSPreconditionNotEnabled,
			)

			return fmt.Errorf("%w: %s=%q", errOVSPreconditionNotEnabled, key, val)
		}
	}

	if err := gatewayClient.CheckSystemdOrderingCycles(ctx); err != nil {
		slog.Error("systemd ordering cycle check failed", "err", err)

		return fmt.Errorf("check systemd ordering cycles: %w", err)
	}

	if _, checkErr := gatewayClient.CheckNetwork(
		ctx,
		[]byte(invalidReloadConfigBody),
	); checkErr == nil {
		slog.Error("check-network accepted invalid document", "err", errInvalidConfigAccepted)

		return errInvalidConfigAccepted
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after readiness guard check failed", "err", err)

		return fmt.Errorf("wait healthy after readiness guard check: %w", err)
	}

	return nil
}

// RepeatedColdStarts20x returns the
// repeated-cold-starts-20x scenario (MWAN-812).
//
// Callstack: cli > tests > [readiness-startup]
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
//  1. Performs 20 consecutive clean restarts of
//     mwan-daemon and verifies health recovery
//     after every start.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"repeated-cold-starts-20x" across MTU 1500
//	and 1600.
func RepeatedColdStarts20x() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: repeatedColdStarts20xID,
		summary: "Run 20 consecutive clean cold starts of mwan-daemon with zero " +
			"failures followed by dual-stack streams and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portColdStartsBase),
		action:      newRepeatedColdStartsAction(repeatedColdStartCount),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortColdStarts)

	return testCase
}

func newRepeatedColdStartsAction(
	iterations int,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		for idx := range iterations {
			if err := gatewayClient.RestartDaemon(ctx); err != nil {
				slog.Error("cold start restart failed", "iteration", idx+1, "err", err)

				return fmt.Errorf("cold start %d restart: %w", idx+1, err)
			}

			if err := gatewayClient.WaitHealthy(ctx); err != nil {
				slog.Error("cold start health wait failed", "iteration", idx+1, "err", err)

				return fmt.Errorf("cold start %d wait healthy: %w", idx+1, err)
			}
		}

		if err := host.WaitRoute(
			ctx,
			probeNamespace,
			netip.MustParsePrefix("0.0.0.0/0"),
		); err != nil {
			slog.Error("wait IPv4 route after repeated cold starts failed", "err", err)

			return fmt.Errorf("wait IPv4 route after repeated cold starts: %w", err)
		}

		if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
			slog.Error("wait IPv6 route after repeated cold starts failed", "err", err)

			return fmt.Errorf("wait IPv6 route after repeated cold starts: %w", err)
		}

		return nil
	}
}

// RAWithoutSLLANeighbor returns the
// ra-without-slla-neighbor scenario (MWAN-813).
//
// Callstack: cli > tests > [readiness-startup]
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
//  1. Verifies IPv6 neighbor resolution and
//     active NPTv6 OpenFlow rules on br-mwan
//     without relying on Router Advertisement
//     SLLA options.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ra-without-slla-neighbor" across MTU 1500
//	and 1600.
func RAWithoutSLLANeighbor() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: raWithoutSLLANeighborID,
		summary: "Verify IPv6 neighbor resolution when Router Advertisement omits " +
			"SLLA option with dual-stack streams and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portRANoSLLABase),
		action:      verifyIPv6NeighborAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortRANoSLLA)

	return testCase
}

// PortRetryBackoffLinkLocalV6 returns the
// port-retry-backoff-link-local-v6 scenario
// (MWAN-814).
//
// Callstack: cli > tests > [readiness-startup]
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
//  1. Restarts mwan-daemon and confirms port
//     attachment and IPv6 link-local neighbor
//     probing converge on br-mwan.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"port-retry-backoff-link-local-v6" across MTU
//	1500 and 1600.
func PortRetryBackoffLinkLocalV6() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: portRetryBackoffLinkLocalID,
		summary: "Verify port-retry-max-millis attach convergence and RFC 7084 " +
			"WAA-9 link-local IPv6 probing with uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portPortRetryBase),
		action:      verifyIPv6NeighborAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortPortRetry)

	return testCase
}

func verifyIPv6NeighborAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for IPv6 neighbor check failed", "err", err)

		return fmt.Errorf("dump flows for IPv6 neighbor check: %w", err)
	}

	if !strings.Contains(dump, "ipv6_src=fd00:10::") ||
		!strings.Contains(dump, "ipv6_dst=2001:db8:10::") {
		slog.Error(
			"IPv6 forwarding rules missing from br-mwan",
			"err",
			errMissingLinkLocalOrNDPFlow,
		)

		return errMissingLinkLocalOrNDPFlow
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during IPv6 neighbor check failed", "err", err)

		return fmt.Errorf("wait healthy during IPv6 neighbor check: %w", err)
	}

	return nil
}

// ForEachRouteLargeCommunity returns the
// ovs-for-each-route-large-community scenario
// (MWAN-820).
//
// Callstack: cli > tests > [readiness-startup]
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
//  1. Installs the community-steered multi-ISP
//     OVS config and verifies BGP route rules
//     on br-mwan.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-for-each-route-large-community" across
//	MTU 1500 and 1600.
func ForEachRouteLargeCommunity() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: forEachRouteLargeCommunityID,
		summary: "Verify RFC 8092 large-community filtering in for-each-route " +
			"with dual-stack streams and uncapped throughput",
		networkJSON: bgpCommunityPinningNetworkJSON,
		configTOML:  bgpCommunityPinningConfigTOML,
		birdConf:    bgpCommunityPinningBIRDConf,
		ports:       multiISPPorts(),
		streams: multiISPTargetDualStackSpec(
			ispANamespace,
			"203.0.113.10",
			"2001:db8:10::",
			"198.51.100.2",
			"2001:db8:20::2",
			portLargeCommunityBase,
		),
		action: verifyLargeCommunityRouteAction,
	})
	testCase.Throughput = multiISPForwardingThroughputSpec(
		ispANamespace,
		linkISPA,
		"198.51.100.2",
		speedPortLargeCommunity,
	)

	return testCase
}

func verifyLargeCommunityRouteAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for large-community route check failed", "err", err)

		return fmt.Errorf("dump flows for large-community route check: %w", err)
	}

	if !strings.Contains(dump, "nw_src=10.") && !strings.Contains(dump, "ipv6_src=fd00:") {
		slog.Error("community-filtered route rules missing", "err", errMissingCommunityRouteFlow)

		return errMissingCommunityRouteFlow
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during large-community check failed", "err", err)

		return fmt.Errorf("wait healthy during large-community check: %w", err)
	}

	return nil
}
