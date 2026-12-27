package ovs

// Hard-crash BFD failover scenario (MWAN-774) verifies that terminating
// mwan-daemon with SIGKILL prevents graceful BGP shutdown and BFD AdminDown,
// causing BIRD on the downstream router to detect BFD timeout and withdraw the
// IPv4 default route within 5 seconds while OVS hardware dataplane flows stay
// installed.
//
// Example:
//
//	Running bfd-sigkill-crash verifies established BGP peers, kills
//	mwan-daemon with SIGKILL, confirms 0.0.0.0/0 disappears in probe within
//	5 seconds, restarts mwan-daemon cleanly, waits for route restoration,
//	and verifies dual-stack UDP streams with OVS-DOCA hardware offload at
//	MTU 1500 and 1600.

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
	bfdSigkillCrashID     = "bfd-sigkill-crash"
	sigkillRestartTimeout = 30 * time.Second
	portSigkillProbeV4    = 46601
	portSigkillISPV4      = 47601
	portSigkillProbeV6    = 46602
	portSigkillISPV6      = 47602
	portSigkillProbeV6In  = 46603
	portSigkillISPV6In    = 47603
)

var errBFDRouteNotWithdrawn = errors.New("IPv4 default route was not withdrawn after SIGKILL")

type sigkillCrashTiming struct {
	routeRemovalLimit time.Duration
	restartTimeout    time.Duration
	waitTimeout       func(ctx context.Context, limit time.Duration) (<-chan time.Time, func())
}

func defaultSigkillCrashTiming() sigkillCrashTiming {
	return sigkillCrashTiming{
		routeRemovalLimit: bfdRouteRemovalLimit,
		restartTimeout:    sigkillRestartTimeout,
		waitTimeout: func(_ context.Context, limit time.Duration) (<-chan time.Time, func()) {
			timer := time.NewTimer(limit)

			return timer.C, func() { timer.Stop() }
		},
	}
}

// BFDSigkillCrash returns the bfd-sigkill-crash
// scenario definition (MWAN-774).
//
// Callstack: cli > tests > [bfd-sigkill-crash]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newSigkillCrashAction (sigkill_crash.go)
//
// What it does:
//  1. Installs static BGP peers with BFD
//     (300ms tx/rx, multiplier 3) and graceful
//     restart on BlueField-2 and BIRD in probe.
//  2. Kills mwan-daemon with SIGKILL, confirms
//     BIRD withdraws 0.0.0.0/0 within 5 seconds
//     via BFD timeout, restarts mwan-daemon
//     cleanly, and waits for BGP routes to return.
//  3. Runs four dual-stack UDP streams at MTU
//     1500 and 1600 and verifies zero packet loss
//     and >= 90% OVS-DOCA hardware offload.
//
// Example:
//
//	The returned Test has ID "bfd-sigkill-crash",
//	runs its SIGKILL recovery action before
//	traffic, and watches routes after recovery.
func BFDSigkillCrash() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: bfdSigkillCrashID,
		summary: "Kill mwan-daemon with SIGKILL, verify BFD withdraws 0.0.0.0/0 within 5s, " +
			"restart cleanly, and verify dual-stack offload",
		networkJSON: speedNetworkJSON,
		configTOML:  bfdFrozenCardConfigTOML,
		birdConf:    bfdFrozenCardBIRDConf,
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
			portProbeV4:   portSigkillProbeV4,
			portISPV4:     portSigkillISPV4,
			portProbeV6:   portSigkillProbeV6,
			portISPV6:     portSigkillISPV6,
			portProbeV6In: portSigkillProbeV6In,
			portISPV6In:   portSigkillISPV6In,
		},
		action: newSigkillCrashAction(defaultSigkillCrashTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newSigkillCrashAction(
	timing sigkillCrashTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if err := verifyBGPPeersEstablished(ctx, gatewayClient); err != nil {
			return err
		}

		ipv4Default := netip.MustParsePrefix("0.0.0.0/0")
		ipv6Default := netip.MustParsePrefix("::/0")

		watchCtx, cancelWatch := context.WithCancel(ctx)
		defer cancelWatch()

		routeEvents, err := host.WatchRoute(watchCtx, probeNamespace, ipv4Default)
		if err != nil {
			slog.Error("watch IPv4 default route before SIGKILL failed", "err", err)

			return fmt.Errorf("watch IPv4 default route before SIGKILL: %w", err)
		}

		if err := gatewayClient.KillDaemon(ctx); err != nil {
			slog.Error("send SIGKILL to mwan-daemon failed", "err", err)

			return fmt.Errorf("kill mwan-daemon: %w", err)
		}

		restartNeeded := true
		defer func() {
			if !restartNeeded {
				return
			}

			restartCtx, cancel := context.WithTimeout(
				context.WithoutCancel(ctx),
				timing.restartTimeout,
			)
			defer cancel()

			if restartErr := gatewayClient.RestartDaemon(restartCtx); restartErr != nil {
				slog.Error("defer restart mwan-daemon after SIGKILL failed", "err", restartErr)
			}
		}()

		if err := waitRouteWithdrawn(ctx, routeEvents, timing); err != nil {
			return err
		}

		cancelWatch()

		if err := gatewayClient.RestartDaemon(ctx); err != nil {
			slog.Error("restart mwan-daemon after SIGKILL failed", "err", err)

			return fmt.Errorf("restart mwan-daemon after SIGKILL: %w", err)
		}

		restartNeeded = false

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after SIGKILL restart failed", "err", err)

			return fmt.Errorf("wait healthy after SIGKILL restart: %w", err)
		}

		for _, prefix := range []netip.Prefix{ipv4Default, ipv6Default} {
			if err := host.WaitRoute(ctx, probeNamespace, prefix); err != nil {
				slog.Error(
					"wait BGP route restored after SIGKILL failed",
					"prefix",
					prefix,
					"err",
					err,
				)

				return fmt.Errorf("wait route %s after SIGKILL: %w", prefix, err)
			}
		}

		return nil
	}
}

func verifyBGPPeersEstablished(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	status, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		slog.Error("read BGP status before SIGKILL failed", "err", err)

		return fmt.Errorf("read BGP status before SIGKILL: %w", err)
	}

	if !status.AllEstablished || len(status.Peers) == 0 {
		slog.Error(
			"BGP peers not established before SIGKILL",
			"all_established",
			status.AllEstablished,
			"peers",
			len(status.Peers),
			"err",
			errBGPPeersNotEstablished,
		)

		return fmt.Errorf(
			"%w: all_established=%t peers=%d",
			errBGPPeersNotEstablished,
			status.AllEstablished,
			len(status.Peers),
		)
	}

	return nil
}

func waitRouteWithdrawn(
	ctx context.Context,
	events <-chan runner.RouteEvent,
	timing sigkillCrashTiming,
) error {
	timeoutCh, stopTimer := timing.waitTimeout(ctx, timing.routeRemovalLimit)
	defer stopTimer()

	for {
		select {
		case evt, ok := <-events:
			if !ok {
				slog.Error("route watcher closed before withdrawal", "err", errBFDRouteNotWithdrawn)

				return fmt.Errorf("%w: route watcher closed", errBFDRouteNotWithdrawn)
			}

			if evt.Err != nil {
				slog.Error("route watcher error during SIGKILL test", "err", evt.Err)

				return fmt.Errorf("watch route during SIGKILL: %w", evt.Err)
			}

			if evt.Removed {
				return nil
			}
		case <-timeoutCh:
			slog.Error(
				"default route not withdrawn within BFD limit after SIGKILL",
				"limit",
				timing.routeRemovalLimit,
				"err",
				errBFDRouteNotWithdrawn,
			)

			return fmt.Errorf("%w within %s", errBFDRouteNotWithdrawn, timing.routeRemovalLimit)
		case <-ctx.Done():
			slog.Error("wait for BFD route withdrawal canceled", "err", ctx.Err())

			return fmt.Errorf("wait for BFD route withdrawal: %w", ctx.Err())
		}
	}
}
