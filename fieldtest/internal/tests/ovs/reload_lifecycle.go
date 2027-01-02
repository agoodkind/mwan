package ovs

// P1 reload, restart, and lifecycle scenarios
// (MWAN-801 through MWAN-807) verify live ISP
// gateway MAC rotation, SIGHUP reloads, OVS
// restart with health changes, and daemon stop
// past the BGP graceful-restart timer.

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
	ispGatewayMACRotationID          = "isp-gateway-mac-rotation"
	sighup1ISPTo2ISPReloadID         = "sighup-1isp-to-2isp-reload"
	sighupCommentOnlyReloadID        = "sighup-comment-only-reload"
	sighupCheckIntervalReloadID      = "sighup-check-interval-reload"
	sighupInvalidConfigRejectID      = "sighup-invalid-config-reject"
	ovsdbVSwitchdRestartHealthFlipID = "ovsdb-and-vswitchd-restart-health-flip"
	daemonStopPastBGPGRTimerID       = "daemon-stop-past-bgp-gr-timer"

	rotatedISPGatewayMAC = "00:00:5e:00:53:99"
	defaultISPGatewayMAC = "00:00:5e:00:53:10"

	portMACRotationBase   = 48101
	portReload1To2Base    = 48111
	portReloadCommentBase = 48121
	portReloadCheckBase   = 48131
	portReloadInvalidBase = 48141
	portOVSRestartFlip    = 48151
	portDaemonStopGRBase  = 48161

	speedPortMACRotation   = 5601
	speedPortReload1To2    = 5641
	speedPortReloadComment = 5681
	speedPortReloadCheck   = 5721
	speedPortReloadInvalid = 5761
	speedPortOVSRestart    = 5801
	speedPortDaemonStopGR  = 5841

	bgpGRWithdrawWaitTimeout = 45 * time.Second
	invalidReloadConfigBody  = `{"ietf-interfaces:interfaces":{"goodkind-mwan-steering:dataplane":"invalid"}}`
)

var (
	errHashChangedOnNoopReload    = errors.New("network hash changed after unchanged reload")
	errHashUnchangedAfterReload   = errors.New("network hash did not change after config reload")
	errInvalidConfigAccepted      = errors.New("gateway accepted invalid network configuration")
	errHealthIntervalNotFound     = errors.New("health check interval token not found in fixture")
	errRouteNotWithdrawnAfterStop = errors.New("default route was not withdrawn past BGP GR timer")
	errRouteWatcherFailed         = errors.New("route watcher reported error while daemon stopped")
)

// ISPGatewayMACRotation returns the
// isp-gateway-mac-rotation scenario (MWAN-801).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Rotates the ISP gateway MAC on nic1 while
//     dual-stack UDP streams run.
//  2. Waits for br-mwan OpenFlow rules to
//     reflect the rotated next-hop MAC.
//  3. Runs uncapped TCP, UDP, and 60-second
//     sustained throughput with hardware offload.
//
// Example:
//
//	The returned scenario carries ID
//	"isp-gateway-mac-rotation" across MTU 1500
//	and 1600.
func ISPGatewayMACRotation() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: ispGatewayMACRotationID,
		summary: "Rotate ISP gateway MAC and verify live next-hop MAC OpenFlow updates " +
			"with zero loss and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portMACRotationBase),
		action:      newISPGatewayMACRotationAction(defaultBGPFlowTiming()),
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortMACRotation)
	testCase.ActionCleanup = func(
		ctx context.Context,
		host runner.Host,
		_ runner.Gateway,
	) error {
		if err := host.SetLinkMAC(ctx, ispNamespace, linkISPNIC, defaultISPGatewayMAC); err != nil {
			slog.Error("restore ISP gateway MAC failed", "err", err)

			return fmt.Errorf("restore ISP gateway MAC: %w", err)
		}

		return nil
	}

	return testCase
}

func newISPGatewayMACRotationAction(
	timing bgpFlowTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if err := host.SetLinkMAC(ctx, ispNamespace, linkISPNIC, rotatedISPGatewayMAC); err != nil {
			slog.Error("rotate ISP gateway MAC failed", "err", err)

			return fmt.Errorf("rotate ISP gateway MAC: %w", err)
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"br-mwan rules updated with rotated ISP gateway MAC",
			timing,
			func(dump string) bool {
				return strings.Contains(strings.ToLower(dump), rotatedISPGatewayMAC)
			},
		); err != nil {
			return err
		}

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after MAC rotation failed", "err", err)

			return fmt.Errorf("wait healthy after MAC rotation: %w", err)
		}

		return nil
	}
}

// SIGHUP1ISPTo2ISPReload returns the
// sighup-1isp-to-2isp-reload scenario
// (MWAN-802).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Starts with a single-ISP OVS configuration
//     and reloads to a two-ISP configuration via
//     SIGHUP while dual-stack traffic runs.
//  2. Waits for both ISP providers to become
//     healthy and verifies uncapped throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"sighup-1isp-to-2isp-reload" across MTU 1500
//	and 1600.
func SIGHUP1ISPTo2ISPReload() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: sighup1ISPTo2ISPReloadID,
		summary: "Add a second ISP live via SIGHUP while traffic is running " +
			"and verify uncapped throughput",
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
			portReload1To2Base,
		),
		action: newSIGHUP1ISPTo2ISPAction(defaultBGPFlowTiming()),
	})
	testCase.Throughput = multiISPForwardingThroughputSpec(
		ispANamespace,
		linkISPA,
		"198.51.103.2",
		speedPortReload1To2,
	)

	return testCase
}

func newSIGHUP1ISPTo2ISPAction(
	timing bgpFlowTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		_ runner.Host,
		gatewayClient runner.Gateway,
	) error {
		cfg := runner.GatewayConfig{
			NetworkJSON: multiISPWeightedLBNetworkJSON,
			ConfigTOML:  nil,
		}
		if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
			slog.Error("reload 2-ISP config failed", "err", err)

			return fmt.Errorf("reload 2-ISP config: %w", err)
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"br-mwan rules include both ISP-A and ISP-B after SIGHUP reload",
			timing,
			func(dump string) bool {
				return strings.Contains(dump, "203.0.113.10") &&
					strings.Contains(dump, "198.51.101.10")
			},
		); err != nil {
			return err
		}

		if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
			return err
		}

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after 2-ISP reload failed", "err", err)

			return fmt.Errorf("wait healthy after 2-ISP reload: %w", err)
		}

		return nil
	}
}

// SIGHUPCommentOnlyReload returns the
// sighup-comment-only-reload scenario
// (MWAN-803).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Reloads an unchanged OVS network document
//     via SIGHUP while dual-stack streams run.
//  2. Confirms the loaded network hash stays
//     unchanged and runs uncapped throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"sighup-comment-only-reload" across MTU 1500
//	and 1600.
func SIGHUPCommentOnlyReload() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: sighupCommentOnlyReloadID,
		summary: "Reload unchanged config via SIGHUP under load with zero flow " +
			"disruption and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portReloadCommentBase),
		action:      sighupCommentOnlyReloadAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortReloadComment)

	return testCase
}

func sighupCommentOnlyReloadAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read network hash before no-op reload failed", "err", err)

		return fmt.Errorf("read network hash before reload: %w", err)
	}

	cfg := runner.GatewayConfig{
		NetworkJSON: speedNetworkJSON,
		ConfigTOML:  nil,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("no-op SIGHUP reload failed", "err", err)

		return fmt.Errorf("no-op SIGHUP reload: %w", err)
	}

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read network hash after no-op reload failed", "err", err)

		return fmt.Errorf("read network hash after reload: %w", err)
	}

	if afterHash != beforeHash {
		slog.Error(
			"network hash changed after unchanged reload",
			"before",
			beforeHash,
			"after",
			afterHash,
			"err",
			errHashChangedOnNoopReload,
		)

		return fmt.Errorf(
			"%w: before=%s after=%s",
			errHashChangedOnNoopReload,
			beforeHash,
			afterHash,
		)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after unchanged reload failed", "err", err)

		return fmt.Errorf("wait healthy after unchanged reload: %w", err)
	}

	return nil
}

// SIGHUPCheckIntervalReload returns the
// sighup-check-interval-reload scenario
// (MWAN-804).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Reloads a network document with an
//     adjusted health-check interval via SIGHUP
//     while dual-stack streams run.
//  2. Confirms the loaded network hash changes
//     with zero packet loss and uncapped speed.
//
// Example:
//
//	The returned scenario carries ID
//	"sighup-check-interval-reload" across MTU
//	1500 and 1600.
func SIGHUPCheckIntervalReload() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: sighupCheckIntervalReloadID,
		summary: "Reload health check interval live via SIGHUP under load with " +
			"zero drops and uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portReloadCheckBase),
		action:      sighupCheckIntervalReloadAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortReloadCheck)

	return testCase
}

func sighupCheckIntervalReloadAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read network hash before interval reload failed", "err", err)

		return fmt.Errorf("read network hash before interval reload: %w", err)
	}

	const oldInterval = `"interval-millis": 1000`
	const newInterval = `"interval-millis": 2000`

	if !bytes.Contains(speedNetworkJSON, []byte(oldInterval)) {
		slog.Error("fixture missing interval-millis token", "err", errHealthIntervalNotFound)

		return errHealthIntervalNotFound
	}

	updatedJSON := bytes.Replace(speedNetworkJSON, []byte(oldInterval), []byte(newInterval), 1)
	cfg := runner.GatewayConfig{
		NetworkJSON: updatedJSON,
		ConfigTOML:  nil,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("reload updated check interval failed", "err", err)

		return fmt.Errorf("reload updated check interval: %w", err)
	}

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read network hash after interval reload failed", "err", err)

		return fmt.Errorf("read network hash after interval reload: %w", err)
	}

	if afterHash == beforeHash {
		slog.Error(
			"network hash unchanged after interval reload",
			"hash",
			afterHash,
			"err",
			errHashUnchangedAfterReload,
		)

		return fmt.Errorf("%w: hash=%s", errHashUnchangedAfterReload, afterHash)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after interval reload failed", "err", err)

		return fmt.Errorf("wait healthy after interval reload: %w", err)
	}

	return nil
}

// SIGHUPInvalidConfigReject returns the
// sighup-invalid-config-reject scenario
// (MWAN-805).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Sends an invalid network document through
//     check-network and SIGHUP reload while
//     dual-stack streams run.
//  2. Verifies rejection, unchanged network
//     hash, intact br-mwan rules, and uncapped
//     throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"sighup-invalid-config-reject" across MTU
//	1500 and 1600.
func SIGHUPInvalidConfigReject() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: sighupInvalidConfigRejectID,
		summary: "Reject invalid config via SIGHUP while keeping active OVS rules " +
			"intact and verifying uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portReloadInvalidBase),
		action:      sighupInvalidConfigRejectAction,
	})
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortReloadInvalid)

	return testCase
}

func sighupInvalidConfigRejectAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read hash before invalid reload failed", "err", err)

		return fmt.Errorf("read hash before invalid reload: %w", err)
	}

	invalidBytes := []byte(invalidReloadConfigBody)
	if _, checkErr := gatewayClient.CheckNetwork(ctx, invalidBytes); checkErr == nil {
		slog.Error("check-network accepted invalid config", "err", errInvalidConfigAccepted)

		return fmt.Errorf("check-network: %w", errInvalidConfigAccepted)
	}

	cfg := runner.GatewayConfig{
		NetworkJSON: invalidBytes,
		ConfigTOML:  nil,
	}
	if reloadErr := gatewayClient.ReloadDaemon(ctx, &cfg); reloadErr == nil {
		slog.Error("ReloadDaemon accepted invalid config", "err", errInvalidConfigAccepted)

		return fmt.Errorf("ReloadDaemon: %w", errInvalidConfigAccepted)
	}

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read hash after invalid reload failed", "err", err)

		return fmt.Errorf("read hash after invalid reload: %w", err)
	}

	if afterHash != beforeHash {
		slog.Error(
			"hash changed after rejected invalid reload",
			"before",
			beforeHash,
			"after",
			afterHash,
			"err",
			errHashChangedOnNoopReload,
		)

		return fmt.Errorf(
			"%w: before=%s after=%s",
			errHashChangedOnNoopReload,
			beforeHash,
			afterHash,
		)
	}

	dump, err := gatewayClient.DumpFlows(ctx, ovsBridgeName)
	if err != nil {
		slog.Error("dump flows after rejected reload failed", "err", err)

		return fmt.Errorf("dump flows after rejected reload: %w", err)
	}

	if !hasSpeedNetworkOpenFlowRules(dump) {
		return errOpenFlowConditionTimeout
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after invalid reload failed", "err", err)

		return fmt.Errorf("wait healthy after invalid reload: %w", err)
	}

	return nil
}

// DBAndVSwitchdRestartHealthFlip returns the
// ovsdb-and-vswitchd-restart-health-flip
// scenario (MWAN-806).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Marks isp-a unhealthy while restarting OVS
//     daemons on BlueField-2.
//  2. Confirms reinstalled rules steer traffic
//     to healthy isp-b with uncapped throughput.
//
// Example:
//
//	The returned scenario carries ID
//	"ovsdb-and-vswitchd-restart-health-flip"
//	across MTU 1500 and 1600.
func DBAndVSwitchdRestartHealthFlip() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: ovsdbVSwitchdRestartHealthFlipID,
		summary: "Restart OVS daemons while flipping ISP health and verify " +
			"reinstalled rules steer to healthy isp-b with uncapped throughput",
		networkJSON: multiISPFailoverNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: multiISPTargetDualStackSpec(
			ispBNamespace,
			"198.51.101.10",
			"2001:db8:11::",
			"198.51.103.2",
			"2001:db8:22::2",
			portOVSRestartFlip,
		),
		action: newOVSRestartHealthFlipAction(defaultBGPFlowTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true
	testCase.Throughput = multiISPForwardingThroughputSpec(
		ispBNamespace,
		linkISPB,
		"198.51.103.2",
		speedPortOVSRestart,
	)
	testCase.ActionCleanup = func(
		ctx context.Context,
		host runner.Host,
		_ runner.Gateway,
	) error {
		return setISPAHealthTargets(ctx, host, true)
	}

	return testCase
}

func newOVSRestartHealthFlipAction(
	timing bgpFlowTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if err := setISPAHealthTargets(ctx, host, false); err != nil {
			return err
		}

		if err := gatewayClient.RestartOVS(ctx); err != nil {
			slog.Error("restart OVS daemons failed", "err", err)

			return fmt.Errorf("restart OVS daemons: %w", err)
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"br-mwan rules reinstalled with isp-b active after OVS restart",
			timing,
			func(dump string) bool {
				return strings.Contains(dump, "198.51.101.10")
			},
		); err != nil {
			return err
		}

		if err := waitProviderHealth(ctx, gatewayClient, false); err != nil {
			return err
		}

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after OVS restart health flip failed", "err", err)

			return fmt.Errorf("wait healthy after OVS restart health flip: %w", err)
		}

		if err := host.WaitRoute(
			ctx,
			probeNamespace,
			netip.MustParsePrefix("0.0.0.0/0"),
		); err != nil {
			slog.Error("wait IPv4 default route after OVS restart failed", "err", err)

			return fmt.Errorf("wait IPv4 default route: %w", err)
		}

		if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
			slog.Error("wait IPv6 default route after OVS restart failed", "err", err)

			return fmt.Errorf("wait IPv6 default route: %w", err)
		}

		return nil
	}
}

// DaemonStopPastBGPGRTimer returns the
// daemon-stop-past-bgp-gr-timer scenario
// (MWAN-807).
//
// Callstack: cli > tests > [reload-lifecycle]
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
//  1. Stops mwan-daemon past BIRD's graceful
//     restart timer and confirms route withdrawal.
//  2. Restarts mwan-daemon, waits for BGP route
//     restoration, and verifies uncapped speed.
//
// Example:
//
//	The returned scenario carries ID
//	"daemon-stop-past-bgp-gr-timer" across MTU
//	1500 and 1600.
func DaemonStopPastBGPGRTimer() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: daemonStopPastBGPGRTimerID,
		summary: "Stop mwan-daemon past BGP GR timer, verify route withdrawal and " +
			"restoration on start with uncapped throughput",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams:     singleISPDualStackSpec(portDaemonStopGRBase),
		action:      newDaemonStopPastBGPGRTimerAction(bgpGRWithdrawWaitTimeout),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true
	testCase.Throughput = singleISPForwardingThroughputSpec(speedPortDaemonStopGR)
	testCase.ActionCleanup = func(
		ctx context.Context,
		_ runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if err := gatewayClient.RestartDaemon(ctx); err != nil {
			slog.Error("cleanup restart mwan-daemon failed", "err", err)

			return fmt.Errorf("cleanup restart mwan-daemon: %w", err)
		}

		return nil
	}

	return testCase
}

func newDaemonStopPastBGPGRTimerAction(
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
			slog.Error("start route watcher before daemon stop failed", "err", err)

			return fmt.Errorf("start route watcher: %w", err)
		}

		if err := gatewayClient.StopDaemon(ctx); err != nil {
			slog.Error("stop mwan-daemon failed", "err", err)

			return fmt.Errorf("stop mwan-daemon: %w", err)
		}

		if err := waitRouteWithdrawal(watchCtx, events); err != nil {
			return err
		}

		if err := gatewayClient.RestartDaemon(ctx); err != nil {
			slog.Error("restart mwan-daemon after GR expiry failed", "err", err)

			return fmt.Errorf("restart mwan-daemon after GR expiry: %w", err)
		}

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after GR expiry restart failed", "err", err)

			return fmt.Errorf("wait healthy after GR expiry restart: %w", err)
		}

		if err := host.WaitRoute(ctx, probeNamespace, defaultV4); err != nil {
			slog.Error("wait restored IPv4 default route failed", "err", err)

			return fmt.Errorf("wait restored IPv4 default route: %w", err)
		}

		if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
			slog.Error("wait restored IPv6 default route failed", "err", err)

			return fmt.Errorf("wait restored IPv6 default route: %w", err)
		}

		return nil
	}
}

func waitRouteWithdrawal(
	ctx context.Context,
	events <-chan runner.RouteEvent,
) error {
	for {
		select {
		case event, ok := <-events:
			if !ok {
				slog.Error(
					"route watcher channel closed before withdrawal",
					"err",
					errRouteNotWithdrawnAfterStop,
				)

				return errRouteNotWithdrawnAfterStop
			}

			if event.Err != nil {
				slog.Error("route watcher error while daemon stopped", "err", event.Err)

				return fmt.Errorf("%w: %w", errRouteWatcherFailed, event.Err)
			}

			if event.Removed {
				return nil
			}
		case <-ctx.Done():
			slog.Error("route not withdrawn before timeout", "err", ctx.Err())

			return fmt.Errorf("%w: %w", errRouteNotWithdrawnAfterStop, ctx.Err())
		}
	}
}
