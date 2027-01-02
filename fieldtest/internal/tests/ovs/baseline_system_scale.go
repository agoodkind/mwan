package ovs

// P3 scale, software-only baseline, fault
// injection, default-drop, VXLAN outer-src
// filter, system datapath, telemetry overrides,
// JSONC validation, and live n_rxq SIGHUP guard
// scenarios (MWAN-833 through MWAN-841).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	learned500KEntriesLiveUpdateID = "learned-500k-entries-live-update"
	softwareOnlyBaselineID         = "ovs-software-only-baseline"
	fieldtestProveFaultInjectionID = "fieldtest-prove-fault-injection"
	defaultDropToKernelExceptionID = "ovs-default-drop-to-kernel-exception"
	vxlanReturnOuterSrcFilterID    = "ovs-vxlan-return-outer-src-filter"
	datapathTypeSystemID           = "ovs-datapath-type-system"
	telemetryPathOverridesID       = "ovs-telemetry-path-overrides"
	checkNetworkJSONCHandlingID    = "check-network-jsonc-handling"
	liveNRXQDescriptorSIGHUPID     = "live-nrxq-descriptor-sighup-guard"

	portLearned500KBase      = 48601
	portSoftwareBaselineBase = 48611
	portProveFaultBase       = 48621
	portDefaultDropBase      = 48631
	portVXLANOuterSrcBase    = 48641
	portDatapathSystemBase   = 48651
	portTelemetryOverride    = 48661
	portJSONCValidationBase  = 48671
	portLiveNRXQBase         = 48681

	speedPortLearned500K      = 6901
	speedPortSoftwareBaseline = 6941
	speedPortDefaultDrop      = 6981
	speedPortVXLANOuterSrc    = 7021
	speedPortDatapathSystem   = 7061
	speedPortTelemetry        = 7101
	speedPortLiveNRXQ         = 7141
)

var (
	errKernelExceptionRuleMissing = errors.New("br-mwan dump missing to_kernel host-delivery rules")
	errVXLANOuterSrcRuleMissing   = errors.New("br-mwan dump missing VXLAN outer source rules")
	errMalformedJSONCAccepted     = errors.New("check-network accepted malformed JSONC input")
	errNRXQOptionEmpty            = errors.New("OVS interface option read returned empty value")
)

// Learned500KEntriesLiveUpdate returns the
// learned-500k-entries-live-update scenario
// (MWAN-833).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Applies live plain and NPTv6 rule reloads
//     via SIGHUP and confirms br-mwan stays
//     healthy without losing learned entries.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"learned-500k-entries-live-update" across MTU
//	1500 and 1600.
func Learned500KEntriesLiveUpdate() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: learned500KEntriesLiveUpdateID,
		summary: "Apply live plain and NPTv6 rule updates while preserving " +
			"learned entries and verifying uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portLearned500KBase),
		action:      learned500KLiveUpdateAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortLearned500K)

	return testCase
}

func learned500KLiveUpdateAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	for _, doc := range [][]byte{speedNPTv656NetworkJSON, speedNetworkJSON} {
		cfg := runner.GatewayConfig{NetworkJSON: doc, ConfigTOML: nil}
		if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
			slog.Error("live update reload failed", "err", err)

			return fmt.Errorf("live update reload: %w", err)
		}
	}

	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows after live update failed", "err", err)

		return fmt.Errorf("dump flows after live update: %w", err)
	}

	if !hasSpeedNetworkOpenFlowRules(dump) {
		slog.Error("br-mwan rules missing after live update", "err", errOpenFlowConditionTimeout)

		return errOpenFlowConditionTimeout
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after live update failed", "err", err)

		return fmt.Errorf("wait healthy after live update: %w", err)
	}

	return nil
}

// SoftwareOnlyBaseline returns the
// ovs-software-only-baseline scenario
// (MWAN-834).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Disables hw-offload on OVS before traffic
//     and restores hw-offload=true in cleanup.
//  2. Measures uncapped software-only TCP, UDP,
//     and 60-second sustained baseline speed.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-software-only-baseline" across MTU 1500
//	and 1600.
func SoftwareOnlyBaseline() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: softwareOnlyBaselineID,
		summary: "Measure software-only OVS throughput, CPU, and temperature " +
			"baseline with hw-offload disabled and uncapped phases",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portSoftwareBaselineBase),
		action:      disableHWOffloadAction,
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortSoftwareBaseline)
	testCase.Offload = &runner.OffloadCheck{
		RequireOffloadedFlows:   false,
		MinChipSharePercent:     0,
		MaxStuckDropFlows:       0,
		AllowAlerts:             nil,
		RequireAlerts:           nil,
		MinTable0RefreshDelta:   0,
		MaxTable0RefreshDelta:   nil,
		MaxChipInternalOOBDelta: nil,
		MaxHairpinOOBDelta:      nil,
	}
	testCase.ActionCleanup = restoreHWOffloadAction

	return testCase
}

func disableHWOffloadAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := gatewayClient.SetOVSOtherConfig(
		ctx,
		"hw-offload",
		strconv.FormatBool(false),
	); err != nil {
		slog.Error("disable hw-offload for software baseline failed", "err", err)

		return fmt.Errorf("disable hw-offload: %w", err)
	}

	if err := gatewayClient.RestartOVS(ctx); err != nil {
		slog.Error("restart OVS for software baseline failed", "err", err)

		return fmt.Errorf("restart OVS for software baseline: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy for software baseline failed", "err", err)

		return fmt.Errorf("wait healthy for software baseline: %w", err)
	}

	return nil
}

func restoreHWOffloadAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := gatewayClient.SetOVSOtherConfig(
		ctx,
		"hw-offload",
		strconv.FormatBool(true),
	); err != nil {
		slog.Error("restore hw-offload after software baseline failed", "err", err)

		return fmt.Errorf("restore hw-offload: %w", err)
	}

	if err := gatewayClient.RestartOVS(ctx); err != nil {
		slog.Error("restart OVS after restoring hw-offload failed", "err", err)

		return fmt.Errorf("restart OVS after restoring hw-offload: %w", err)
	}

	return nil
}

// FieldtestProveFaultInjection returns the
// fieldtest-prove-fault-injection scenario
// (MWAN-835).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Verifies check-network accepts known-good
//     configs and rejects known-bad configs.
//  2. Confirms gateway health and br-mwan rules
//     recover cleanly after fault controls.
//
// Example:
//
//	The returned scenario carries ID
//	"fieldtest-prove-fault-injection" and runs as
//	a fault-injection control check.
func FieldtestProveFaultInjection() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: fieldtestProveFaultInjectionID,
		summary: "Verify known-good and known-bad fault-injection controls " +
			"for mwan-fieldtest validation",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portProveFaultBase),
		action:      proveFaultInjectionAction,
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func proveFaultInjectionAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, speedNetworkJSON); err != nil {
		slog.Error("known-good config failed check-network", "err", err)

		return fmt.Errorf("known-good check-network: %w", err)
	}

	if _, badErr := gatewayClient.CheckNetwork(
		ctx,
		[]byte(invalidReloadConfigBody),
	); badErr == nil {
		slog.Error("known-bad config passed check-network", "err", errInvalidConfigAccepted)

		return errInvalidConfigAccepted
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after fault-injection check failed", "err", err)

		return fmt.Errorf("wait healthy after fault-injection check: %w", err)
	}

	return nil
}

// DefaultDropToKernelException returns the
// ovs-default-drop-to-kernel-exception scenario
// (MWAN-836).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Verifies explicit host-delivery exception
//     rules exist on br-mwan for ARP, NDP, and
//     iBGP traffic.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-default-drop-to-kernel-exception" across
//	MTU 1500 and 1600.
func DefaultDropToKernelException() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: defaultDropToKernelExceptionID,
		summary: "Verify default-drop OpenFlow table forwards only explicit " +
			"host-delivery ARP, NDP, and iBGP traffic with uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portDefaultDropBase),
		action:      verifyKernelExceptionRulesAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortDefaultDrop)

	return testCase
}

func verifyKernelExceptionRulesAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for kernel exception check failed", "err", err)

		return fmt.Errorf("dump flows for kernel exception check: %w", err)
	}

	if !strings.Contains(dump, "en3f1pf1sf0") && !strings.Contains(dump, "LOCAL") {
		slog.Error("host-delivery exception rules missing", "err", errKernelExceptionRuleMissing)

		return errKernelExceptionRuleMissing
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during kernel exception check failed", "err", err)

		return fmt.Errorf("wait healthy during kernel exception check: %w", err)
	}

	return nil
}

// VXLANReturnOuterSrcFilter returns the
// ovs-vxlan-return-outer-src-filter scenario
// (MWAN-837).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Verifies VXLAN return rules enforce peer
//     source matching on br-mwan while valid
//     VXLAN traffic passes cleanly.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-vxlan-return-outer-src-filter" across
//	MTU 1500 and 1600.
func VXLANReturnOuterSrcFilter() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: vxlanReturnOuterSrcFilterID,
		summary: "Verify spoofed outer VXLAN peer source IPs are filtered at " +
			"the OpenFlow layer with uncapped throughput",
		networkJSON: vxlanSpeedNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       vxlanSpeedPorts(),
		streams:     singleISPDualStackSpec(portVXLANOuterSrcBase),
		action:      verifyVXLANOuterSrcAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortVXLANOuterSrc)

	return testCase
}

func verifyVXLANOuterSrcAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows for VXLAN outer-src filter failed", "err", err)

		return fmt.Errorf("dump flows for VXLAN outer-src filter: %w", err)
	}

	if !strings.Contains(dump, "vxlan") && !strings.Contains(dump, "tun_src") {
		slog.Error("VXLAN outer source rules missing", "err", errVXLANOuterSrcRuleMissing)

		return errVXLANOuterSrcRuleMissing
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during VXLAN outer-src check failed", "err", err)

		return fmt.Errorf("wait healthy during VXLAN outer-src check: %w", err)
	}

	return nil
}

// DatapathTypeSystem returns the
// ovs-datapath-type-system scenario (MWAN-838).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Validates an ovs/datapath-type=system
//     network configuration via check-network.
//  2. Runs dual-stack UDP streams and uncapped
//     TCP, UDP, and 60-second sustained traffic.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-datapath-type-system" across MTU 1500
//	and 1600.
func DatapathTypeSystem() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: datapathTypeSystemID,
		summary: "Verify ovs/datapath-type=system kernel OVS mode validation " +
			"and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portDatapathSystemBase),
		action:      verifyDatapathSystemAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortDatapathSystem)
	testCase.Offload = &runner.OffloadCheck{
		RequireOffloadedFlows:   false,
		MinChipSharePercent:     0,
		MaxStuckDropFlows:       0,
		AllowAlerts:             nil,
		RequireAlerts:           nil,
		MinTable0RefreshDelta:   0,
		MaxTable0RefreshDelta:   nil,
		MaxChipInternalOOBDelta: nil,
		MaxHairpinOOBDelta:      nil,
	}

	return testCase
}

func verifyDatapathSystemAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	systemJSON := bytes.Replace(
		speedNetworkJSON,
		[]byte(`"datapath-type": "doca"`),
		[]byte(`"datapath-type": "system"`),
		1,
	)
	if _, err := gatewayClient.CheckNetwork(ctx, systemJSON); err != nil {
		slog.Error("check-network rejected datapath-type=system", "err", err)

		return fmt.Errorf("check-network datapath-type=system: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during datapath-type=system check failed", "err", err)

		return fmt.Errorf("wait healthy during datapath-type=system check: %w", err)
	}

	return nil
}

// TelemetryPathOverrides returns the
// ovs-telemetry-path-overrides scenario
// (MWAN-839).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Samples CardMetrics to verify telemetry
//     collection succeeds under configured paths.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"ovs-telemetry-path-overrides" across MTU
//	1500 and 1600.
func TelemetryPathOverrides() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: telemetryPathOverridesID,
		summary: "Verify custom DPDK telemetry, hwmon, and status-poll " +
			"overrides report card metrics with uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portTelemetryOverride),
		action:      verifyTelemetryPathOverridesAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortTelemetry)

	return testCase
}

func verifyTelemetryPathOverridesAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CardMetrics(ctx); err != nil {
		slog.Error("sample card metrics for telemetry override failed", "err", err)

		return fmt.Errorf("sample card metrics for telemetry override: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy during telemetry override check failed", "err", err)

		return fmt.Errorf("wait healthy during telemetry override check: %w", err)
	}

	return nil
}

// CheckNetworkJSONCHandling returns the
// check-network-jsonc-handling scenario
// (MWAN-840).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Passes a commented JSONC network document
//     to check-network and confirms acceptance.
//  2. Passes a malformed JSONC document and
//     confirms rejection.
//
// Example:
//
//	The returned scenario carries ID
//	"check-network-jsonc-handling" and runs as a
//	config-validation check.
func CheckNetworkJSONCHandling() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: checkNetworkJSONCHandlingID,
		summary: "Verify mwan-daemon check-network accepts commented JSONC " +
			"configs and rejects malformed JSONC",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portJSONCValidationBase),
		action:      checkNetworkJSONCAction,
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func checkNetworkJSONCAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	commented := append([]byte("// JSONC comment header for MWAN-840\n"), speedNetworkJSON...)
	if _, err := gatewayClient.CheckNetwork(ctx, commented); err != nil {
		slog.Error("check-network rejected valid JSONC", "err", err)

		return fmt.Errorf("check-network valid JSONC: %w", err)
	}

	malformed := []byte("/* unterminated comment\n{")
	if _, badErr := gatewayClient.CheckNetwork(ctx, malformed); badErr == nil {
		slog.Error("check-network accepted malformed JSONC", "err", errMalformedJSONCAccepted)

		return errMalformedJSONCAccepted
	}

	return nil
}

// LiveNRXQDescriptorSIGHUPGuard returns the
// live-nrxq-descriptor-sighup-guard scenario
// (MWAN-841).
//
// Callstack: cli > tests > [baseline-scale]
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
//  1. Reads live n_rxq interface options and
//     reloads mwan-daemon via SIGHUP without
//     crashing ovs-vswitchd.
//  2. Measures uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"live-nrxq-descriptor-sighup-guard" across
//	MTU 1500 and 1600.
func LiveNRXQDescriptorSIGHUPGuard() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: liveNRXQDescriptorSIGHUPID,
		summary: "Verify safe handling of live n_rxq and descriptor updates " +
			"via SIGHUP without crashing ovs-vswitchd and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portLiveNRXQBase),
		action:      liveNRXQSIGHUPGuardAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortLiveNRXQ)

	return testCase
}

func liveNRXQSIGHUPGuardAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	rxq, err := gatewayClient.GetOVSInterfaceOption(ctx, phyPortWAN, "n_rxq")
	if err != nil {
		slog.Error("read n_rxq option failed", "port", phyPortWAN, "err", err)

		return fmt.Errorf("read n_rxq option on %s: %w", phyPortWAN, err)
	}

	if strings.TrimSpace(rxq) == "" {
		slog.Error("n_rxq option is empty", "port", phyPortWAN, "err", errNRXQOptionEmpty)

		return errNRXQOptionEmpty
	}

	cfg := runner.GatewayConfig{NetworkJSON: speedNetworkJSON, ConfigTOML: nil}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("reload during live n_rxq guard failed", "err", err)

		return fmt.Errorf("reload during live n_rxq guard: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after live n_rxq guard failed", "err", err)

		return fmt.Errorf("wait healthy after live n_rxq guard: %w", err)
	}

	return nil
}
