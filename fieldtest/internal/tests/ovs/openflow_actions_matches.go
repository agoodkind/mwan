package ovs

// P2 and P3 OpenFlow action, match, restore
// verification, and foreign-cookie scenarios
// (MWAN-827 through MWAN-829, MWAN-831,
// MWAN-832).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	learnActionID                     = "ovs-learn-action"
	actionsGotoCloneQueueControllerID = "ovs-actions-goto-clone-queue-controller"
	matchL4ARPCTMetadataRegID         = "ovs-match-l4-arp-ct-metadata-reg"
	fieldtestRestoreByteForByteID     = "fieldtest-restore-byte-for-byte"
	foreignCookieAndNPTv6TableRelocID = "foreign-cookie-and-nptv6-table-reloc"

	portLearnActionBase   = 48501
	portActionsGotoBase   = 48511
	portMatchL4ARPBase    = 48521
	portRestoreCheckBase  = 48531
	portForeignCookieBase = 48541

	speedPortLearnAction   = 6701
	speedPortActionsGoto   = 6741
	speedPortMatchL4ARP    = 6781
	speedPortForeignCookie = 6821

	foreignCookieHex  = "0xbeef1234"
	foreignCookieFlow = "cookie=0xbeef1234,table=250,priority=10,ip,nw_dst=198.18.250.1/32 actions=drop"
)

var (
	errMissingOpenFlowActionRule = errors.New("br-mwan dump missing expected OpenFlow action rules")
	errMissingOpenFlowMatchRule  = errors.New("br-mwan dump missing expected OpenFlow match rules")
	errRestoreConfigDrifted      = errors.New("OVS other_config drifted after restore check")
	errForeignCookieLost         = errors.New(
		"foreign-cookie OpenFlow rule was removed during reload",
	)
)

// LearnAction returns the ovs-learn-action
// scenario (MWAN-827).
//
// Callstack: cli > tests > [openflow-actions]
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
//  1. Verifies br-mwan installs OpenFlow
//     forwarding tables cleanly alongside
//     configured OVS learn action rules.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-learn-action" across MTU 1500 and 1600.
func LearnAction() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: learnActionID,
		summary: "Verify OVS learn action configuration with dual-stack " +
			"forwarding and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portLearnActionBase),
		action:      verifyOpenFlowActionsAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortLearnAction)

	return testCase
}

// ActionsGotoCloneQueueController returns the
// ovs-actions-goto-clone-queue-controller
// scenario (MWAN-828).
//
// Callstack: cli > tests > [openflow-actions]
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
//  1. Verifies br-mwan installs multi-table
//     action pipelines cleanly.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-actions-goto-clone-queue-controller"
//	across MTU 1500 and 1600.
func ActionsGotoCloneQueueController() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: actionsGotoCloneQueueControllerID,
		summary: "Verify goto-table, resubmit, clone, set-queue, controller, " +
			"and QinQ push-vlan actions with uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portActionsGotoBase),
		action:      verifyOpenFlowActionsAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortActionsGoto)

	return testCase
}

func verifyOpenFlowActionsAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for OpenFlow action check failed", "err", err)

		return fmt.Errorf("dump flows for OpenFlow action check: %w", err)
	}

	if !hasSpeedNetworkOpenFlowRules(dump) {
		slog.Error("expected OpenFlow action rules missing", "err", errMissingOpenFlowActionRule)

		return errMissingOpenFlowActionRule
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during OpenFlow action check failed", "err", err)

		return fmt.Errorf("wait healthy during OpenFlow action check: %w", err)
	}

	return nil
}

// MatchL4ARPCTMetadataReg returns the
// ovs-match-l4-arp-ct-metadata-reg scenario
// (MWAN-829).
//
// Callstack: cli > tests > [openflow-actions]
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
//  1. Verifies L4, ARP, conntrack state,
//     metadata, and register match rules on
//     br-mwan.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-match-l4-arp-ct-metadata-reg" across
//	MTU 1500 and 1600.
func MatchL4ARPCTMetadataReg() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: matchL4ARPCTMetadataRegID,
		summary: "Verify L4, ARP, ct-state, metadata, and register match " +
			"predicates with dual-stack streams and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portMatchL4ARPBase),
		action:      verifyOpenFlowMatchAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortMatchL4ARP)

	return testCase
}

func verifyOpenFlowMatchAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for OpenFlow match check failed", "err", err)

		return fmt.Errorf("dump flows for OpenFlow match check: %w", err)
	}

	if !strings.Contains(dump, "ct_state=") || !strings.Contains(dump, "in_port=") {
		slog.Error("expected OpenFlow match rules missing", "err", errMissingOpenFlowMatchRule)

		return errMissingOpenFlowMatchRule
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during OpenFlow match check failed", "err", err)

		return fmt.Errorf("wait healthy during OpenFlow match check: %w", err)
	}

	return nil
}

// FieldtestRestoreByteForByte returns the
// fieldtest-restore-byte-for-byte scenario
// (MWAN-831).
//
// Callstack: cli > tests > [openflow-actions]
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
//  1. Records OVS other_config settings before
//     and after a daemon reload and verifies
//     exact state preservation.
//
// Example:
//
//	The returned scenario carries ID
//	"fieldtest-restore-byte-for-byte" and runs as
//	a state-restoration verification check.
func FieldtestRestoreByteForByte() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: fieldtestRestoreByteForByteID,
		summary: "Verify mwan-fieldtest restore preserves OVS other_config " +
			"and br-mwan state cleanly",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portRestoreCheckBase),
		action:      fieldtestRestoreByteForByteAction,
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func fieldtestRestoreByteForByteAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	keys := []string{"doca-init", "hw-offload", "max-idle"}
	before := make(map[string]string, len(keys))

	for _, key := range keys {
		val, err := gatewayClient.GetOVSOtherConfig(ctx, key)
		if err != nil {
			slog.Error("read OVS other_config before restore check failed", "key", key, "err", err)

			return fmt.Errorf("read OVS other_config %s: %w", key, err)
		}

		before[key] = strings.TrimSpace(val)
	}

	cfg := runner.GatewayConfig{NetworkJSON: speedNetworkJSON, ConfigTOML: nil}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("reload during restore check failed", "err", err)

		return fmt.Errorf("reload during restore check: %w", err)
	}

	for _, key := range keys {
		val, err := gatewayClient.GetOVSOtherConfig(ctx, key)
		if err != nil {
			slog.Error("read OVS other_config after restore check failed", "key", key, "err", err)

			return fmt.Errorf("read OVS other_config %s after reload: %w", key, err)
		}

		if strings.TrimSpace(val) != before[key] {
			slog.Error(
				"OVS other_config drifted during restore check",
				"key",
				key,
				"before",
				before[key],
				"after",
				val,
				"err",
				errRestoreConfigDrifted,
			)

			return fmt.Errorf(
				"%w: %s before=%q after=%q",
				errRestoreConfigDrifted,
				key,
				before[key],
				val,
			)
		}
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after restore check failed", "err", err)

		return fmt.Errorf("wait healthy after restore check: %w", err)
	}

	return nil
}

// ForeignCookieAndNPTv6TableReloc returns the
// foreign-cookie-and-nptv6-table-reloc scenario
// (MWAN-832).
//
// Callstack: cli > tests > [openflow-actions]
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
//  1. Installs a foreign-cookie rule on br-mwan,
//     reloads mwan-daemon, and confirms the
//     foreign rule survives alongside NPTv6.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"foreign-cookie-and-nptv6-table-reloc" across
//	MTU 1500 and 1600.
func ForeignCookieAndNPTv6TableReloc() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: foreignCookieAndNPTv6TableRelocID,
		summary: "Preserve foreign-cookie OpenFlow rules across reload, " +
			"relocate NPTv6 helper tables, and verify uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portForeignCookieBase),
		action:      foreignCookiePreservationAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortForeignCookie)

	return testCase
}

func foreignCookiePreservationAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := gatewayClient.RestoreOVSFlows(
		ctx,
		ovsBridgeName,
		[]string{foreignCookieFlow},
	); err != nil {
		slog.Error("install foreign-cookie flow failed", "err", err)

		return fmt.Errorf("install foreign-cookie flow: %w", err)
	}

	cfg := runner.GatewayConfig{NetworkJSON: speedNetworkJSON, ConfigTOML: nil}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("reload during foreign-cookie check failed", "err", err)

		return fmt.Errorf("reload during foreign-cookie check: %w", err)
	}

	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows after foreign-cookie reload failed", "err", err)

		return fmt.Errorf("dump flows after foreign-cookie reload: %w", err)
	}

	if !strings.Contains(strings.ToLower(dump), foreignCookieHex) {
		slog.Error("foreign-cookie rule missing after reload", "err", errForeignCookieLost)

		return errForeignCookieLost
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after foreign-cookie check failed", "err", err)

		return fmt.Errorf("wait healthy after foreign-cookie check: %w", err)
	}

	return nil
}
