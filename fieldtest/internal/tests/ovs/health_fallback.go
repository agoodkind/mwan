package ovs

// Condition unhealthy-connection scenario (MWAN-797) verifies that mwan-daemon
// installs OpenFlow fallback flows guarded by condition/unhealthy-connection
// only when the named ISP is unhealthy, removes those fallback flows while the
// ISP is healthy or after recovery, and offloads dual-stack traffic on
// BlueField-2 at MTU 1500 and MTU 1600.
//
// Example:
//
//	Running ovs-condition-unhealthy-connection confirms table 32 and table
//	42 fallback flows are absent while isp-a is healthy, removes isp-a's
//	health targets to verify table 32 and table 42 install and steer 100% of
//	dual-stack flows to isp-b, then restores isp-a to verify fallback flows
//	are removed and 100% of flows return to isp-a.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_condition_unhealthy_connection_network.json
var ovsConditionUnhealthyConnectionNetworkJSON []byte

const (
	ovsConditionUnhealthyConnectionID = "ovs-condition-unhealthy-connection"

	unhealthyCondFlowWaitTimeout = 20 * time.Second
	unhealthyCondFlowPoll        = 250 * time.Millisecond
	unhealthyCondRestoreTimeout  = 45 * time.Second

	unhealthyCondPrimaryV4Resubmit  = "actions=resubmit(,31)"
	unhealthyCondFallbackV4Resubmit = "actions=resubmit(,32)"
	unhealthyCondPrimaryV6Resubmit  = "actions=resubmit(,41)"
	unhealthyCondFallbackV6Resubmit = "actions=resubmit(,42)"
	unhealthyCondPrimaryV4Table     = "table=31,"
	unhealthyCondFallbackV4Table    = "table=32,"
	unhealthyCondPrimaryV6Table     = "table=41,"
	unhealthyCondFallbackV6Table    = "table=42,"

	unhealthyCondPhasePrimary   = 0
	unhealthyCondPhaseFallback  = 1
	unhealthyCondPhaseRecovered = 2
)

var (
	errUnhealthyCondFlowsMismatch = errors.New(
		"OVS flows did not match expected condition/unhealthy-connection state",
	)
	errUnhealthyCondVariantBuild = errors.New(
		"failed to build invalid condition/unhealthy-connection config variant",
	)
	errUnhealthyCondCheckAccepted = errors.New(
		"mwan-daemon check-network accepted invalid condition/unhealthy-connection config",
	)
)

// ConditionUnhealthyConnection returns the
// ovs-condition-unhealthy-connection P0 scenario
// definition (MWAN-797).
//
// Callstack: cli > tests > [ovs-condition-unhealthy-connection]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - newConditionUnhealthyConnectionAction (health_fallback.go)
//
// What it does:
//  1. Installs mutually exclusive primary
//     (healthy-connection: isp-a) and fallback
//     (unhealthy-connection: isp-a) OpenFlow
//     rules for IPv4 (tables 20, 31, 32) and
//     IPv6 (tables 0, 41, 42).
//  2. Verifies fallback flows are absent while
//     isp-a is healthy and 100% of dual-stack
//     UDP flows use isp-a.
//  3. Fails isp-a health probes, verifies
//     fallback flows install while primary flows
//     are removed, and confirms 100% of flows
//     use isp-b.
//  4. Restores isp-a health probes, verifies
//     fallback flows are removed and 100% of
//     flows return to isp-a, and confirms
//     check-network rejects invalid condition
//     variants with >= 90% offload and zero BGP
//     route withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-condition-unhealthy-connection" and runs
//	at MTU 1500 and MTU 1600.
func ConditionUnhealthyConnection() runner.Test {
	return runner.Test{
		ID: ovsConditionUnhealthyConnectionID,
		Summary: "Verify condition/unhealthy-connection installs fallback flows " +
			"only while the named ISP is unhealthy",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsConditionUnhealthyConnectionNetworkJSON,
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
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newConditionUnhealthyConnectionAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newConditionUnhealthyConnectionAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		srcOffset := pass * selectWatchPassSrcStride
		dstOffset := pass * selectWatchPassDstStride
		pass++

		return verifyUnhealthyConditionPass(ctx, host, gatewayClient, srcOffset, dstOffset)
	}
}

func verifyUnhealthyConditionPass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
		return err
	}

	if err := waitUnhealthyConditionFlows(ctx, gatewayClient, false); err != nil {
		return err
	}

	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		unhealthyCondPhasePrimary,
		ispANamespace,
		"healthy-primary-isp-a",
	); err != nil {
		return err
	}

	if err := runUnhealthyFallbackCycle(
		ctx,
		host,
		gatewayClient,
		srcOffset,
		dstOffset,
	); err != nil {
		return err
	}

	if err := checkInvalidUnhealthyCondRejected(ctx, gatewayClient); err != nil {
		return err
	}

	slog.Info("verified condition/unhealthy-connection install, fallback, and removal end to end")

	return nil
}

func runUnhealthyFallbackCycle(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	if err := setISPAHealthTargets(ctx, host, false); err != nil {
		return err
	}

	targetsRemoved := true
	defer func() {
		if !targetsRemoved {
			return
		}

		restoreCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			unhealthyCondRestoreTimeout,
		)
		defer cancel()

		if err := setISPAHealthTargets(restoreCtx, host, true); err != nil {
			slog.Error("restore isp-a health targets after error failed", "err", err)
		}
	}()

	if err := waitProviderHealth(ctx, gatewayClient, false); err != nil {
		return err
	}

	if err := waitUnhealthyConditionFlows(ctx, gatewayClient, true); err != nil {
		return err
	}

	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		unhealthyCondPhaseFallback,
		ispBNamespace,
		"unhealthy-fallback-isp-b",
	); err != nil {
		return err
	}

	if err := setISPAHealthTargets(ctx, host, true); err != nil {
		return err
	}

	targetsRemoved = false

	if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
		return err
	}

	if err := waitUnhealthyConditionFlows(ctx, gatewayClient, false); err != nil {
		return err
	}

	return runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		unhealthyCondPhaseRecovered,
		ispANamespace,
		"recovered-primary-isp-a",
	)
}

func waitUnhealthyConditionFlows(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantFallbackInstalled bool,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, unhealthyCondFlowWaitTimeout)
	defer cancel()

	ticker := time.NewTicker(unhealthyCondFlowPoll)
	defer ticker.Stop()

	var lastErr error

	for {
		raw, err := gatewayClient.DumpFlows(waitCtx, ovsBridgeNameMWAN)
		if err == nil {
			checkErr := ValidateUnhealthyConditionFlows(raw, wantFallbackInstalled)
			if checkErr == nil {
				break
			}

			lastErr = checkErr
		} else {
			lastErr = err
		}

		select {
		case <-waitCtx.Done():
			slog.Error(
				"OVS flows did not converge to expected unhealthy-connection state",
				"want_fallback_installed",
				wantFallbackInstalled,
				"last_err",
				lastErr,
				"err",
				waitCtx.Err(),
			)

			return fmt.Errorf(
				"%w (want_fallback=%t): %w",
				errUnhealthyCondFlowsMismatch,
				wantFallbackInstalled,
				lastErr,
			)
		case <-ticker.C:
		}
	}

	slog.Info(
		"verified OpenFlow condition/unhealthy-connection table state",
		"fallback_installed",
		wantFallbackInstalled,
	)

	return nil
}

// ValidateUnhealthyConditionFlows verifies that
// br-mwan installs primary table 31/41 flows and
// omits fallback table 32/42 flows when
// wantFallbackInstalled is false, and installs
// fallback table 32/42 flows while omitting
// primary table 31/41 flows when
// wantFallbackInstalled is true.
//
// Callstack: cli > runner > tests > [ovs-condition-unhealthy-connection]
//
// Called by:
//
//	waitUnhealthyConditionFlows (health_fallback.go)
//
// Example:
//
//	When wantFallbackInstalled is true, a dump
//	containing actions=resubmit(,32),
//	actions=resubmit(,42), table=32, and table=42
//	without table 31 or 41 tokens returns nil.
func ValidateUnhealthyConditionFlows(raw string, wantFallbackInstalled bool) error {
	primaryTokens := []string{
		unhealthyCondPrimaryV4Resubmit,
		unhealthyCondPrimaryV6Resubmit,
		unhealthyCondPrimaryV4Table,
		unhealthyCondPrimaryV6Table,
	}
	fallbackTokens := []string{
		unhealthyCondFallbackV4Resubmit,
		unhealthyCondFallbackV6Resubmit,
		unhealthyCondFallbackV4Table,
		unhealthyCondFallbackV6Table,
	}

	required := primaryTokens
	forbidden := fallbackTokens
	if wantFallbackInstalled {
		required = fallbackTokens
		forbidden = primaryTokens
	}

	for _, token := range required {
		if !strings.Contains(raw, token) {
			slog.Warn(
				"OVS flow dump missing expected condition/unhealthy-connection token",
				"token",
				token,
				"want_fallback",
				wantFallbackInstalled,
				"err",
				errUnhealthyCondFlowsMismatch,
			)

			return fmt.Errorf(
				"%w: missing required token %q (want_fallback=%t)",
				errUnhealthyCondFlowsMismatch,
				token,
				wantFallbackInstalled,
			)
		}
	}

	for _, token := range forbidden {
		if strings.Contains(raw, token) {
			slog.Warn(
				"OVS flow dump contains forbidden condition/unhealthy-connection token",
				"token",
				token,
				"want_fallback",
				wantFallbackInstalled,
				"err",
				errUnhealthyCondFlowsMismatch,
			)

			return fmt.Errorf(
				"%w: unexpected forbidden token %q (want_fallback=%t)",
				errUnhealthyCondFlowsMismatch,
				token,
				wantFallbackInstalled,
			)
		}
	}

	return nil
}

func buildInvalidUnhealthyCondVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		fallbackV4Condition = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"ipv4\",\n" +
			"              \"unhealthy-connection\": \"isp-a\"\n" +
			"            },"
		bothConditions = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"ipv4\",\n" +
			"              \"healthy-connection\": \"isp-a\",\n" +
			"              \"unhealthy-connection\": \"isp-a\"\n" +
			"            },"
		unknownConnection = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"ipv4\",\n" +
			"              \"unhealthy-connection\": \"isp-unknown\"\n" +
			"            },"
		crossFamilyCollision = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"ipv6\",\n" +
			"              \"unhealthy-connection\": \"isp-a\"\n" +
			"            },"
	)

	text := string(base)
	if !strings.Contains(text, fallbackV4Condition) {
		return nil, errUnhealthyCondVariantBuild
	}

	return []invalidIndirectVariant{
		{
			name:    "both-health-conditions",
			payload: []byte(strings.Replace(text, fallbackV4Condition, bothConditions, 1)),
		},
		{
			name:    "unknown-unhealthy-connection",
			payload: []byte(strings.Replace(text, fallbackV4Condition, unknownConnection, 1)),
		},
		{
			name:    "cross-family-collision",
			payload: []byte(strings.Replace(text, fallbackV4Condition, crossFamilyCollision, 1)),
		},
	}, nil
}

func checkInvalidUnhealthyCondRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidUnhealthyCondVariants(ovsConditionUnhealthyConnectionNetworkJSON)
	if err != nil {
		slog.Error("build invalid unhealthy-connection variants failed", "err", err)

		return err
	}

	return verifyInvalidWatchVariantsRejected(
		ctx,
		gatewayClient,
		variants,
		errUnhealthyCondCheckAccepted,
		"condition/unhealthy-connection",
	)
}
