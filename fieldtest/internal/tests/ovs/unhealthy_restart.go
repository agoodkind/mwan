package ovs

// Unhealthy ISP restart scenario (MWAN-775) verifies that restarting
// mwan-daemon.service while primary isp-a is unhealthy preserves backup isp-b
// health state, keeps dual-stack traffic on isp-b with zero packet loss and
// >= 90% OVS-DOCA hardware offload, and causes zero BGP default route
// withdrawal at MTU 1500 and 1600.
//
// Example:
//
//	Running unhealthy-isp-restart removes isp-a's health target loopbacks,
//	waits for GetStatus to report isp-a unhealthy and isp-b healthy, restarts
//	mwan-daemon.service while dual-stack UDP streams run over isp-b, confirms
//	isp-a remains unhealthy after restart, and verifies MTU 1500 and 1600.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	unhealthyISPRestartID    = "unhealthy-isp-restart"
	unhealthyRestartMaxPolls = 90
	portUnhealthyP1ProbeV4   = 46901
	portUnhealthyP1ISPV4     = 47901
	portUnhealthyP1ProbeV6   = 46902
	portUnhealthyP1ISPV6     = 47902
	portUnhealthyP1ProbeV6In = 46903
	portUnhealthyP1ISPV6In   = 47903
	portUnhealthyP2ProbeV4   = 46911
	portUnhealthyP2ISPV4     = 47911
	portUnhealthyP2ProbeV6   = 46912
	portUnhealthyP2ISPV6     = 47912
	portUnhealthyP2ProbeV6In = 46913
	portUnhealthyP2ISPV6In   = 47913
)

type unhealthyRestartTiming struct {
	pollInterval    time.Duration
	maxAttempts     int
	waitTimeout     time.Duration
	reconcileSettle time.Duration
	after           func(ctx context.Context, dur time.Duration) error
}

func defaultUnhealthyRestartTiming() unhealthyRestartTiming {
	return unhealthyRestartTiming{
		pollInterval:    multiISPHealthPoll,
		maxAttempts:     unhealthyRestartMaxPolls,
		waitTimeout:     multiISPHealthTimeout,
		reconcileSettle: multiISPReconcileSettle,
		after:           sleepWithContext,
	}
}

// UnhealthyISPRestart returns the
// unhealthy-isp-restart scenario definition
// (MWAN-775).
//
// Callstack: cli > tests > [unhealthy-isp-restart]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - multiISPPorts (multi_isp.go)
//   - newUnhealthyISPRestartAction (unhealthy_restart.go)
//
// What it does:
//  1. Installs the two-ISP failover OVS config
//     with static BGP neighbors so mwan-daemon
//     restart uses RFC 4724 Graceful Restart.
//  2. Removes isp-a health targets, waits for
//     GetStatus to mark isp-a unhealthy and
//     isp-b healthy, restarts mwan-daemon while
//     dual-stack UDP streams run over isp-b, and
//     confirms isp-a stays unhealthy after
//     restart.
//  3. Verifies steady-state dual-stack traffic
//     on isp-b with zero loss, zero BGP default
//     route withdrawal, and >= 90% OVS-DOCA
//     hardware offload at MTU 1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"unhealthy-isp-restart" and verifies hitless
//	restart while one WAN provider is unhealthy.
func UnhealthyISPRestart() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: unhealthyISPRestartID,
		summary: "Restart mwan-daemon while isp-a is unhealthy and verify traffic stays on " +
			"isp-b with zero loss, zero BGP withdrawal, and >= 90% offload",
		networkJSON: multiISPFailoverNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: dualStackSpec{
			namePrefix:    "unhealthy-restart-isp-b-",
			sendNS:        probeNamespace,
			recvNS:        ispBNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("198.51.101.10"),
			ispV4:         netip.MustParseAddr("198.51.103.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
			ispV6:         netip.MustParseAddr("2001:db8:22::2"),
			portProbeV4:   portUnhealthyP2ProbeV4,
			portISPV4:     portUnhealthyP2ISPV4,
			portProbeV6:   portUnhealthyP2ProbeV6,
			portISPV6:     portUnhealthyP2ISPV6,
			portProbeV6In: portUnhealthyP2ProbeV6In,
			portISPV6In:   portUnhealthyP2ISPV6In,
		},
		action: newUnhealthyISPRestartAction(defaultUnhealthyRestartTiming()),
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func unhealthyRestartPhaseStreams() []runner.Stream {
	return dualStackStreams(dualStackSpec{
		namePrefix:    "unhealthy-restart-live-",
		sendNS:        probeNamespace,
		recvNS:        ispBNamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("198.51.101.10"),
		ispV4:         netip.MustParseAddr("198.51.103.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
		ispV6:         netip.MustParseAddr("2001:db8:22::2"),
		portProbeV4:   portUnhealthyP1ProbeV4,
		portISPV4:     portUnhealthyP1ISPV4,
		portProbeV6:   portUnhealthyP1ProbeV6,
		portISPV6:     portUnhealthyP1ISPV6,
		portProbeV6In: portUnhealthyP1ProbeV6In,
		portISPV6In:   portUnhealthyP1ISPV6In,
	})
}

func newUnhealthyISPRestartAction(
	timing unhealthyRestartTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var invocation atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if invocation.Add(1) > 1 {
			if err := restoreISPAHealth(ctx, host, gatewayClient, timing); err != nil {
				return err
			}
		}

		if err := setISPAHealthTargets(ctx, host, false); err != nil {
			return err
		}

		restoreOnErr := true
		defer func() {
			if restoreOnErr {
				_ = setISPAHealthTargets(context.WithoutCancel(ctx), host, true)
			}
		}()

		if err := waitProviderHealthWithTiming(ctx, gatewayClient, false, timing); err != nil {
			return err
		}

		if err := timing.after(ctx, timing.reconcileSettle); err != nil {
			return err
		}

		if err := runStreamsAcrossDaemonRestart(ctx, host, gatewayClient, timing); err != nil {
			return err
		}

		restoreOnErr = false

		return nil
	}
}

func restoreISPAHealth(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing unhealthyRestartTiming,
) error {
	if err := setISPAHealthTargets(ctx, host, true); err != nil {
		return err
	}

	if err := waitProviderHealthWithTiming(ctx, gatewayClient, true, timing); err != nil {
		slog.Error("restore isp-a before next MTU pass failed", "err", err)

		return fmt.Errorf("restore isp-a before next MTU pass: %w", err)
	}

	return timing.after(ctx, timing.reconcileSettle)
}

func runStreamsAcrossDaemonRestart(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing unhealthyRestartTiming,
) error {
	ready := make(chan struct{})
	stop := make(chan struct{})

	type outcome struct {
		reports []runner.StreamReport
		err     error
	}

	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(
					"unhealthy-isp-restart stream worker panicked",
					"panic",
					rec,
					"err",
					errMultiISPPhaseFailed,
				)
				done <- outcome{reports: nil, err: errMultiISPPhaseFailed}
			}
		}()

		reports, err := host.RunStreams(
			ctx,
			unhealthyRestartPhaseStreams(),
			multiISPPhaseMTU,
			ready,
			stop,
		)
		done <- outcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case res := <-done:
		slog.Error("unhealthy-isp-restart streams failed before ready", "err", res.err)

		return fmt.Errorf("unhealthy-isp-restart streams failed before ready: %w", res.err)
	case <-ctx.Done():
		close(stop)
		<-done

		return fmt.Errorf("unhealthy-isp-restart streams canceled: %w", ctx.Err())
	}

	restartErr := restartWhileISPAUnhealthy(ctx, gatewayClient, timing)
	close(stop)
	res := <-done

	if restartErr != nil {
		return restartErr
	}

	if res.err != nil {
		slog.Error("unhealthy-isp-restart streams failed", "err", res.err)

		return fmt.Errorf("unhealthy-isp-restart streams: %w", res.err)
	}

	return checkMultiISPPhaseReports(res.reports)
}

func restartWhileISPAUnhealthy(
	ctx context.Context,
	gatewayClient runner.Gateway,
	timing unhealthyRestartTiming,
) error {
	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart mwan-daemon while isp-a unhealthy failed", "err", err)

		return fmt.Errorf("restart mwan-daemon while isp-a unhealthy: %w", err)
	}

	if err := waitProviderHealthWithTiming(ctx, gatewayClient, false, timing); err != nil {
		slog.Error("confirm isp-a unhealthy after restart failed", "err", err)

		return fmt.Errorf("confirm isp-a unhealthy after restart: %w", err)
	}

	return nil
}

func waitProviderHealthWithTiming(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantISPAHealthy bool,
	timing unhealthyRestartTiming,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timing.waitTimeout)
	defer cancel()

	var lastErr error

	for attempt := range timing.maxAttempts {
		statuses, err := gatewayClient.ProviderStatuses(waitCtx)
		if err == nil && providersMatchFamilyHealth(statuses, wantISPAHealthy, wantISPAHealthy) {
			return nil
		}

		if err != nil {
			lastErr = err
		}

		if attempt+1 == timing.maxAttempts {
			break
		}

		if err := timing.after(waitCtx, timing.pollInterval); err != nil {
			slog.Error("provider health wait canceled", "want_isp_a", wantISPAHealthy, "err", err)

			return fmt.Errorf(
				"%w (isp-a=%t, isp-b=true): %w",
				errProviderHealthTimeout,
				wantISPAHealthy,
				err,
			)
		}
	}

	slog.Error(
		"provider health did not converge",
		"want_isp_a",
		wantISPAHealthy,
		"last_err",
		lastErr,
		"err",
		errProviderHealthTimeout,
	)

	if lastErr != nil {
		return fmt.Errorf(
			"%w (isp-a=%t, isp-b=true): %w",
			errProviderHealthTimeout,
			wantISPAHealthy,
			lastErr,
		)
	}

	return fmt.Errorf("%w (isp-a=%t, isp-b=true)", errProviderHealthTimeout, wantISPAHealthy)
}
