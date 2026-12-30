package ovs

// Condition family=any scenario (MWAN-798) verifies that OpenFlow rules with
// condition/family=any remain active while either IPv4 or IPv6 health probes
// pass on the named ISP, switch to fallback rules only when both families fail,
// and recover as soon as a single family recovers on BlueField-2 at MTU 1500
// and MTU 1600.
//
// Example:
//
//	Running ovs-condition-family-any confirms primary tables 31 and 41 stay
//	installed when only IPv6 fails on isp-a, stay installed when only IPv4
//	fails on isp-a, switch to fallback tables 32 and 42 on isp-b only when
//	both IPv4 and IPv6 fail, and return to isp-a when only IPv6 recovers.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_condition_family_any_network.json
var ovsConditionFamilyAnyNetworkJSON []byte

const (
	ovsConditionFamilyAnyID = "ovs-condition-family-any"

	familyAnyPhaseBothHealthy    = 0
	familyAnyPhaseV4OnlyHealthy  = 1
	familyAnyPhaseV6OnlyHealthy  = 2
	familyAnyPhaseBothUnhealthy  = 3
	familyAnyPhaseSingleRecovery = 4
)

var (
	errFamilyAnyVariantBuild = errors.New(
		"failed to build invalid condition/family=any config variant",
	)
	errFamilyAnyCheckAccepted = errors.New(
		"mwan-daemon check-network accepted invalid condition/family=any config",
	)
)

// ConditionFamilyAny returns the
// ovs-condition-family-any P0 scenario
// definition (MWAN-798).
//
// Callstack: cli > tests > [ovs-condition-family-any]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - newConditionFamilyAnyAction (family_any_condition.go)
//
// What it does:
//  1. Installs mutually exclusive primary
//     (family=any, healthy-connection: isp-a)
//     and fallback (family=any,
//     unhealthy-connection: isp-a) OpenFlow
//     flows for IPv4 (tables 20, 31, 32) and
//     IPv6 (tables 0, 41, 42).
//  2. Verifies primary tables 31 and 41 remain
//     installed and steer 100% of dual-stack
//     UDP flows to isp-a when both families are
//     healthy, when only IPv4 is healthy, and
//     when only IPv6 is healthy.
//  3. Fails both IPv4 and IPv6 on isp-a to
//     verify fallback tables 32 and 42 install
//     and steer 100% of dual-stack flows to
//     isp-b, then restores only IPv6 to verify
//     single-family recovery back to isp-a.
//  4. Confirms check-network rejects invalid
//     family values and cross-family collisions
//     with >= 90% offload and zero BGP route
//     withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-condition-family-any" and runs at
//	MTU 1500 and MTU 1600.
func ConditionFamilyAny() runner.Test {
	return runner.Test{
		ID: ovsConditionFamilyAnyID,
		Summary: "Verify condition/family=any stays active when either IPv4 or " +
			"IPv6 is healthy and fails over only when both fail",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsConditionFamilyAnyNetworkJSON,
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
		Action:                   newConditionFamilyAnyAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newConditionFamilyAnyAction() func(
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

		return verifyFamilyAnyPass(ctx, host, gatewayClient, srcOffset, dstOffset)
	}
}

func verifyFamilyAnyPass(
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
		familyAnyPhaseBothHealthy,
		ispANamespace,
		"both-healthy-isp-a",
	); err != nil {
		return err
	}

	if err := runFamilyAnyTransitions(ctx, host, gatewayClient, srcOffset, dstOffset); err != nil {
		return err
	}

	if err := checkInvalidFamilyAnyRejected(ctx, gatewayClient); err != nil {
		return err
	}

	slog.Info("verified condition/family=any across all dual-stack health combinations")

	return nil
}

func runFamilyAnyTransitions(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	var v4Removed, v6Removed bool
	defer func() {
		restoreFamilyAnyTargets(ctx, host, v4Removed, v6Removed)
	}()

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, false); err != nil {
		return err
	}

	v6Removed = true

	if err := verifyFamilyAnySingleOutage(
		ctx,
		host,
		gatewayClient,
		srcOffset,
		dstOffset,
		true,
		false,
		familyAnyPhaseV4OnlyHealthy,
		"v4-only-healthy-isp-a",
	); err != nil {
		return err
	}

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, true); err != nil {
		return err
	}

	v6Removed = false

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV4, false); err != nil {
		return err
	}

	v4Removed = true

	if err := verifyFamilyAnySingleOutage(
		ctx,
		host,
		gatewayClient,
		srcOffset,
		dstOffset,
		false,
		true,
		familyAnyPhaseV6OnlyHealthy,
		"v6-only-healthy-isp-a",
	); err != nil {
		return err
	}

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, false); err != nil {
		return err
	}

	v6Removed = true

	if err := verifyFamilyAnyDualOutageAndRecovery(
		ctx,
		host,
		gatewayClient,
		srcOffset,
		dstOffset,
		&v6Removed,
	); err != nil {
		return err
	}

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV4, true); err != nil {
		return err
	}

	v4Removed = false

	return waitProviderHealth(ctx, gatewayClient, true)
}

func restoreFamilyAnyTargets(
	ctx context.Context,
	host runner.Host,
	v4Removed bool,
	v6Removed bool,
) {
	if !v4Removed && !v6Removed {
		return
	}

	restoreCtx, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		unhealthyCondRestoreTimeout,
	)
	defer cancel()

	if v4Removed {
		if err := setISPAFamilyHealthTarget(
			restoreCtx,
			host,
			ispAHealthTargetV4,
			true,
		); err != nil {
			slog.Error("restore isp-a IPv4 health target after error failed", "err", err)
		}
	}

	if v6Removed {
		if err := setISPAFamilyHealthTarget(
			restoreCtx,
			host,
			ispAHealthTargetV6,
			true,
		); err != nil {
			slog.Error("restore isp-a IPv6 health target after error failed", "err", err)
		}
	}
}

func verifyFamilyAnySingleOutage(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
	v4Up bool,
	v6Up bool,
	phaseIdx uint16,
	phase string,
) error {
	if err := waitProviderFamilyHealth(ctx, gatewayClient, v4Up, v6Up); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, multiISPReconcileSettle); err != nil {
		return err
	}

	raw, err := gatewayClient.DumpFlows(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error(
			"dump OpenFlow flows during single-family outage failed",
			"phase",
			phase,
			"err",
			err,
		)

		return fmt.Errorf("dump OpenFlow flows (%s): %w", phase, err)
	}

	if err := ValidateUnhealthyConditionFlows(raw, false); err != nil {
		return err
	}

	return runSelectWatchBatchPair(ctx, host, srcOffset, dstOffset, phaseIdx, ispANamespace, phase)
}

func verifyFamilyAnyDualOutageAndRecovery(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
	v6Removed *bool,
) error {
	if err := waitProviderFamilyHealth(ctx, gatewayClient, false, false); err != nil {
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
		familyAnyPhaseBothUnhealthy,
		ispBNamespace,
		"both-unhealthy-fallback-isp-b",
	); err != nil {
		return err
	}

	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, true); err != nil {
		return err
	}

	*v6Removed = false

	if err := waitProviderFamilyHealth(ctx, gatewayClient, false, true); err != nil {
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
		familyAnyPhaseSingleRecovery,
		ispANamespace,
		"single-family-recovery-isp-a",
	)
}

func buildInvalidFamilyAnyVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		fallbackV4Condition = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"any\",\n" +
			"              \"unhealthy-connection\": \"isp-a\"\n" +
			"            },"
		invalidEnum = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"dual\",\n" +
			"              \"unhealthy-connection\": \"isp-a\"\n" +
			"            },"
		anyVsIPv4Collision = "\"name\": \"fallback-v4-new\",\n" +
			"            \"table\": 20,\n" +
			"            \"priority\": 100,\n" +
			"            \"condition\": {\n" +
			"              \"family\": \"ipv4\",\n" +
			"              \"unhealthy-connection\": \"isp-a\"\n" +
			"            },"
	)

	text := string(base)
	if !strings.Contains(text, fallbackV4Condition) {
		return nil, errFamilyAnyVariantBuild
	}

	return []invalidIndirectVariant{
		{
			name:    "invalid-family-enum",
			payload: []byte(strings.Replace(text, fallbackV4Condition, invalidEnum, 1)),
		},
		{
			name:    "any-vs-ipv4-collision",
			payload: []byte(strings.Replace(text, fallbackV4Condition, anyVsIPv4Collision, 1)),
		},
	}, nil
}

func checkInvalidFamilyAnyRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidFamilyAnyVariants(ovsConditionFamilyAnyNetworkJSON)
	if err != nil {
		slog.Error("build invalid condition/family=any variants failed", "err", err)

		return err
	}

	return verifyInvalidWatchVariantsRejected(
		ctx,
		gatewayClient,
		variants,
		errFamilyAnyCheckAccepted,
		"condition/family=any",
	)
}
