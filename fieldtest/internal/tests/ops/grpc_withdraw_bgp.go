package ops

// Manual gRPC BGP withdraw and announce scenario
// (MWAN-865) verifies that WithdrawRoutes latches
// manual withdrawal across multiple reconcile
// intervals until AnnounceRoutes clears the latch
// and re-advertises default routes.
//
// Example:
//
//	Running grpc-manual-bgp-withdraw-announce calls
//	WithdrawRoutes, waits across three 1-second
//	reconciles, then calls AnnounceRoutes and
//	verifies default route restoration.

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
	grpcManualBGPID           = "grpc-manual-bgp-withdraw-announce"
	manualWithdrawHoldWait    = 3500 * time.Millisecond
	manualWithdrawStatusWait  = 15 * time.Second
	manualWithdrawRouteWindow = 30 * time.Second
)

var (
	errBGPControllerUnavailable = errors.New("gateway does not implement runner.BGPController")
	errManualWithdrawNotLatched = errors.New(
		"mwan-daemon resumed BGP announcement while manual withdrawal was latched",
	)
	errManualAnnounceDidNotResume = errors.New(
		"mwan-daemon did not resume BGP announcement after AnnounceRoutes",
	)
)

// GRPCManualBGPWithdrawAnnounce returns the
// grpc-manual-bgp-withdraw-announce scenario
// definition (MWAN-865).
//
// Callstack: cli > tests > [grpc-manual-bgp-withdraw-announce]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyManualBGPWithdrawAnnounce (manual_withdraw_bgp.go)
//
// What it does:
//  1. Verifies BGP peers are established and
//     announcing default routes.
//  2. Calls WithdrawRoutes over gRPC, confirms
//     Announcing transitions to false, and holds
//     across multiple reconcile intervals to prove
//     reconcile loops do not re-announce.
//  3. Calls AnnounceRoutes over gRPC and verifies
//     Announcing returns to true and both default
//     routes reinstall on probe.
//
// Example:
//
//	The returned Test has ID
//	"grpc-manual-bgp-withdraw-announce" and runs
//	at MTU 1500.
func GRPCManualBGPWithdrawAnnounce() runner.Test {
	testCase := newControlPlaneTest(controlPlaneTestSpec{
		id: grpcManualBGPID,
		summary: "Verify gRPC WithdrawRoutes keeps default routes withdrawn across " +
			"reconciles until AnnounceRoutes passes readiness",
		networkJSON:   nil,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyManualBGPWithdrawAnnounce,
		actionCleanup: ensureRoutesAnnouncedCleanup,
	})
	testCase.ExpectRouteRemovalWithin = manualWithdrawRouteWindow

	return testCase
}

func verifyManualBGPWithdrawAnnounce(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	controller, hasController := gatewayClient.(runner.BGPController)
	if !hasController {
		return errBGPControllerUnavailable
	}

	if err := waitBGPAnnouncing(ctx, gatewayClient, true); err != nil {
		return fmt.Errorf("verify initial BGP announcing: %w", err)
	}

	if err := controller.WithdrawRoutes(ctx); err != nil {
		return fmt.Errorf("call WithdrawRoutes: %w", err)
	}

	if err := waitBGPAnnouncing(ctx, gatewayClient, false); err != nil {
		return fmt.Errorf("wait BGP announcing false after withdraw: %w", err)
	}

	timer := time.NewTimer(manualWithdrawHoldWait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("wait manual withdrawal hold: %w", ctx.Err())
	case <-timer.C:
	}

	status, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		return fmt.Errorf("read BGPStatus during manual withdrawal hold: %w", err)
	}

	if status.Announcing {
		slog.Error(
			"BGP resumed announcing while manually withdrawn",
			"err",
			errManualWithdrawNotLatched,
		)

		return errManualWithdrawNotLatched
	}

	if err := controller.AnnounceRoutes(ctx); err != nil {
		return fmt.Errorf("call AnnounceRoutes: %w", err)
	}

	if err := waitBGPAnnouncing(ctx, gatewayClient, true); err != nil {
		slog.Error(
			"BGP did not resume announcing after AnnounceRoutes",
			"err",
			errManualAnnounceDidNotResume,
		)

		return fmt.Errorf("%w: %w", errManualAnnounceDidNotResume, err)
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("0.0.0.0/0")); err != nil {
		return fmt.Errorf("wait IPv4 default route after AnnounceRoutes: %w", err)
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
		return fmt.Errorf("wait IPv6 default route after AnnounceRoutes: %w", err)
	}

	slog.Info("verified gRPC manual BGP withdraw latch and announce recovery")

	return nil
}

func ensureRoutesAnnouncedCleanup(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	controller, hasController := gatewayClient.(runner.BGPController)
	if !hasController {
		return nil
	}

	if err := controller.AnnounceRoutes(ctx); err != nil {
		slog.Error("cleanup AnnounceRoutes failed", "err", err)

		return fmt.Errorf("cleanup AnnounceRoutes: %w", err)
	}

	return nil
}

func waitBGPAnnouncing(
	ctx context.Context,
	gatewayClient runner.Gateway,
	want bool,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, manualWithdrawStatusWait)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		status, err := gatewayClient.BGPStatus(waitCtx)
		if err == nil && status.Announcing == want {
			return nil
		}

		select {
		case <-waitCtx.Done():
			slog.Error("BGP announcing state did not converge", "want", want, "err", waitCtx.Err())

			return fmt.Errorf("wait BGP announcing=%t: %w", want, waitCtx.Err())
		case <-ticker.C:
		}
	}
}
