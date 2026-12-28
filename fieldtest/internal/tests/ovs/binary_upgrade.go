package ovs

// Live binary upgrade scenario (MWAN-775) verifies that atomically swapping
// /usr/local/bin/mwan-daemon, restarting mwan-daemon.service, and rolling back
// to the previous binary under active dual-stack traffic causes zero packet
// loss, zero BGP default route withdrawal, and keeps >= 90% OVS-DOCA hardware
// offload at MTU 1500 and 1600.
//
// Example:
//
//	Running live-binary-upgrade starts four dual-stack UDP streams between
//	probe (nic0) and isp (nic1), atomically replaces /usr/local/bin/mwan-daemon
//	with a staged copy, restarts and verifies health, rolls back to .bak,
//	restarts again, and asserts zero lost packets.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	liveBinaryUpgradeID          = "live-binary-upgrade"
	binaryUpgradeCleanupTimeout  = 30 * time.Second
	binaryUpgradeBGPPollInterval = 500 * time.Millisecond
	binaryUpgradeBGPWaitTimeout  = 45 * time.Second
	binaryUpgradeBGPMaxAttempts  = 90

	portBinaryUpgradeProbeV4 = 46801
	portBinaryUpgradeISPV4   = 47801
	portBinaryUpgradeProbeV6 = 46802
	portBinaryUpgradeISPV6   = 47802
	portBinaryUpgradeProbeIn = 46803
	portBinaryUpgradeISPIn   = 47803
)

var errBinaryUpgradeBGPTimeout = errors.New(
	"BGP sessions did not re-establish after daemon restart",
)

type binaryUpgradeTiming struct {
	cleanupTimeout  time.Duration
	bgpPollInterval time.Duration
	bgpWaitTimeout  time.Duration
	bgpMaxAttempts  int
	after           func(ctx context.Context, dur time.Duration) error
}

func defaultBinaryUpgradeTiming() binaryUpgradeTiming {
	return binaryUpgradeTiming{
		cleanupTimeout:  binaryUpgradeCleanupTimeout,
		bgpPollInterval: binaryUpgradeBGPPollInterval,
		bgpWaitTimeout:  binaryUpgradeBGPWaitTimeout,
		bgpMaxAttempts:  binaryUpgradeBGPMaxAttempts,
		after:           sleepWithContext,
	}
}

// LiveBinaryUpgrade returns the
// live-binary-upgrade scenario definition
// (MWAN-775).
//
// Callstack: cli > tests > [live-binary-upgrade]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newLiveBinaryUpgradeAction (binary_upgrade.go)
//
// What it does:
//  1. Installs the single-ISP static-BGP OVS
//     config on BlueField-2 and starts BIRD in
//     probe.
//  2. Starts four dual-stack UDP streams and
//     runs an atomic binary swap, daemon restart,
//     rollback, and second restart while streams
//     remain active.
//  3. Verifies zero packet loss, zero BGP
//     default route withdrawal, and >= 90%
//     OVS-DOCA hardware offload at MTU 1500 and
//     1600.
//
// Example:
//
//	The returned Test has ID "live-binary-upgrade"
//	and verifies hitless upgrade and rollback
//	under load.
func LiveBinaryUpgrade() runner.Test {
	return newDualStackTest(dualStackTestSpec{
		id: liveBinaryUpgradeID,
		summary: "Atomically upgrade and roll back mwan-daemon binary under load " +
			"with zero loss, zero BGP withdrawal, and >= 90% offload",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portBinaryUpgradeProbeV4,
			portISPV4:     portBinaryUpgradeISPV4,
			portProbeV6:   portBinaryUpgradeProbeV6,
			portISPV6:     portBinaryUpgradeISPV6,
			portProbeV6In: portBinaryUpgradeProbeIn,
			portISPV6In:   portBinaryUpgradeISPIn,
		},
		action: newLiveBinaryUpgradeAction(defaultBinaryUpgradeTiming()),
	})
}

func newLiveBinaryUpgradeAction(
	timing binaryUpgradeTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		_ runner.Host,
		gatewayClient runner.Gateway,
	) error {
		cleanupNeeded := true
		restartNeeded := false

		defer func() {
			if !cleanupNeeded {
				return
			}

			cleanupCtx, cancel := context.WithTimeout(
				context.WithoutCancel(ctx),
				timing.cleanupTimeout,
			)
			defer cancel()

			if err := gatewayClient.CleanupDaemonBinary(cleanupCtx); err != nil {
				slog.Error("cleanup mwan-daemon binary after upgrade failure failed", "err", err)
			}

			if !restartNeeded {
				return
			}

			if err := gatewayClient.RestartDaemon(cleanupCtx); err != nil {
				slog.Error("restart mwan-daemon during upgrade cleanup failed", "err", err)

				return
			}

			if err := gatewayClient.WaitHealthy(cleanupCtx); err != nil {
				slog.Error("wait healthy during upgrade cleanup failed", "err", err)
			}
		}()

		if err := gatewayClient.SwapDaemonBinary(ctx); err != nil {
			slog.Error("atomic swap of mwan-daemon binary failed", "err", err)

			return fmt.Errorf("swap mwan-daemon binary: %w", err)
		}

		restartNeeded = true

		if err := restartAndWaitHealthy(ctx, gatewayClient, "upgrade", timing); err != nil {
			return err
		}

		if err := gatewayClient.RollbackDaemonBinary(ctx); err != nil {
			slog.Error("rollback mwan-daemon binary failed", "err", err)

			return fmt.Errorf("rollback mwan-daemon binary: %w", err)
		}

		if err := restartAndWaitHealthy(ctx, gatewayClient, "rollback", timing); err != nil {
			return err
		}

		restartNeeded = false
		cleanupNeeded = false

		return nil
	}
}

func restartAndWaitHealthy(
	ctx context.Context,
	gatewayClient runner.Gateway,
	phase string,
	timing binaryUpgradeTiming,
) error {
	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart mwan-daemon failed", "phase", phase, "err", err)

		return fmt.Errorf("restart mwan-daemon after %s: %w", phase, err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after restart failed", "phase", phase, "err", err)

		return fmt.Errorf("wait healthy after %s: %w", phase, err)
	}

	return waitBGPEstablished(ctx, gatewayClient, phase, timing)
}

func waitBGPEstablished(
	ctx context.Context,
	gatewayClient runner.Gateway,
	phase string,
	timing binaryUpgradeTiming,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timing.bgpWaitTimeout)
	defer cancel()

	var lastErr error

	for attempt := range timing.bgpMaxAttempts {
		status, err := gatewayClient.BGPStatus(waitCtx)
		if err == nil && status.Announcing && status.AllEstablished && len(status.Peers) > 0 {
			return nil
		}

		if err != nil {
			lastErr = err
		}

		if attempt+1 == timing.bgpMaxAttempts {
			break
		}

		if err := timing.after(waitCtx, timing.bgpPollInterval); err != nil {
			slog.Error("BGP establishment wait canceled", "phase", phase, "err", err)

			return fmt.Errorf("%w after %s: %w", errBinaryUpgradeBGPTimeout, phase, err)
		}
	}

	slog.Error(
		"BGP sessions did not re-establish after daemon restart",
		"phase",
		phase,
		"last_err",
		lastErr,
		"err",
		errBinaryUpgradeBGPTimeout,
	)

	if lastErr != nil {
		return fmt.Errorf("%w after %s: %w", errBinaryUpgradeBGPTimeout, phase, lastErr)
	}

	return fmt.Errorf("%w after %s", errBinaryUpgradeBGPTimeout, phase)
}
