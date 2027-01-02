package ops

// BGP graceful restart negotiation and cold-boot
// guard scenario (MWAN-864) verifies that
// graceful restart aware retains routes across a
// daemon restart, graceful restart off drops them,
// and cold boot never sets LocalRestarting.
//
// Example:
//
//	Running bgp-gr-negotiation-cold-boot-guard
//	restarts mwan-daemon under BIRD GR aware,
//	switches BIRD to GR off to confirm route drop,
//	and checks journal logs for cold-boot guards.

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

//go:embed configs/bgp_gr_off_bird.conf
var bgpGROffBIRDConf []byte

const (
	bgpGRNegotiationID        = "bgp-gr-negotiation-cold-boot-guard"
	bgpGRRouteRemovalWindow   = 60 * time.Second
	bgpGRDropWaitTimeout      = 15 * time.Second
	bgpGRJournalInspectLines  = 250
	localRestartingColdMarker = "LocalRestarting=true on cold start"
)

var (
	errJournalReaderUnavailable = errors.New(
		"gateway does not implement runner.DaemonJournalReader",
	)
	errBGPGRRouteDroppedWhenAware = errors.New(
		"default route dropped during restart while BIRD negotiated graceful restart aware",
	)
	errBGPGRRouteNotDroppedWhenOff = errors.New(
		"default route did not drop during restart when BIRD disabled graceful restart",
	)
	errBGPGRColdBootLocalRestarting = errors.New(
		"daemon journal indicated LocalRestarting on cold boot",
	)
	errBGPGRNotEstablished = errors.New(
		"BGP peers did not re-establish after daemon restart",
	)
)

// BGPGRNegotiationColdBootGuard returns the
// bgp-gr-negotiation-cold-boot-guard scenario
// definition (MWAN-864).
//
// Callstack: cli > tests > [bgp-gr-negotiation-cold-boot-guard]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyBGPGRNegotiationAction (gr_negotiation_bgp.go)
//
// What it does:
//  1. Restarts mwan-daemon while BIRD runs with
//     graceful restart aware and verifies the
//     0.0.0.0/0 default route stays installed.
//  2. Reconfigures BIRD with graceful restart off,
//     restarts mwan-daemon, and verifies 0.0.0.0/0
//     drops during the restart and recovers once
//     the daemon becomes healthy.
//  3. Inspects the daemon journal to verify cold
//     boot did not set LocalRestarting, then
//     restores graceful restart aware on BIRD.
//
// Example:
//
//	The returned Test has ID
//	"bgp-gr-negotiation-cold-boot-guard" and runs
//	at MTU 1500.
func BGPGRNegotiationColdBootGuard() runner.Test {
	testCase := newControlPlaneTest(controlPlaneTestSpec{
		id: bgpGRNegotiationID,
		summary: "Verify BGP graceful restart aware retains routes, " +
			"graceful restart off drops them, and cold boot never sets LocalRestarting",
		networkJSON:   nil,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyBGPGRNegotiationAction,
		actionCleanup: restoreBGPGRAwareBIRD,
	})
	testCase.ExpectRouteRemovalWithin = bgpGRRouteRemovalWindow

	return testCase
}

func verifyBGPGRNegotiationAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	journalReader, hasJournal := gatewayClient.(runner.DaemonJournalReader)
	if !hasJournal {
		return errJournalReaderUnavailable
	}

	if err := verifyGRAwareRetainsRoute(ctx, host, gatewayClient); err != nil {
		return err
	}

	if err := verifyGROffDropsRoute(ctx, host, gatewayClient); err != nil {
		return err
	}

	journal, err := journalReader.ReadDaemonJournal(ctx, bgpGRJournalInspectLines)
	if err != nil {
		slog.Error("read daemon journal for cold-boot guard failed", "err", err)

		return fmt.Errorf("read daemon journal for cold-boot guard: %w", err)
	}

	if err := validateColdBootJournal(journal); err != nil {
		return err
	}

	slog.Info("verified BGP graceful restart negotiation and cold-boot guard")

	return nil
}

func verifyGRAwareRetainsRoute(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	events, err := host.WatchRoute(watchCtx, probeNamespace, netip.MustParsePrefix("0.0.0.0/0"))
	if err != nil {
		return fmt.Errorf("watch route during GR-aware restart: %w", err)
	}

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		return fmt.Errorf("restart daemon under GR aware: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		return fmt.Errorf("wait healthy after GR-aware restart: %w", err)
	}

	cancelWatch()

	for evt := range events {
		if evt.Err != nil {
			return fmt.Errorf("GR-aware route watcher failed: %w", evt.Err)
		}

		if evt.Removed {
			slog.Error("default route dropped under GR aware", "err", errBGPGRRouteDroppedWhenAware)

			return errBGPGRRouteDroppedWhenAware
		}
	}

	status, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		return fmt.Errorf("read BGPStatus after GR-aware restart: %w", err)
	}

	if !status.Announcing || !status.AllEstablished {
		slog.Error(
			"BGP not established after GR-aware restart",
			"announcing",
			status.Announcing,
			"all_established",
			status.AllEstablished,
			"err",
			errBGPGRNotEstablished,
		)

		return errBGPGRNotEstablished
	}

	return nil
}

func verifyGROffDropsRoute(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := host.ReconfigureBIRD(ctx, probeNamespace, bgpGROffBIRDConf); err != nil {
		return fmt.Errorf("reconfigure BIRD to graceful restart off: %w", err)
	}

	watchCtx, cancelWatch := context.WithTimeout(ctx, bgpGRDropWaitTimeout)
	defer cancelWatch()

	events, err := host.WatchRoute(watchCtx, probeNamespace, netip.MustParsePrefix("0.0.0.0/0"))
	if err != nil {
		return fmt.Errorf("watch route during GR-off restart: %w", err)
	}

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		return fmt.Errorf("restart daemon under GR off: %w", err)
	}

	dropped := false

	for evt := range events {
		if evt.Err != nil {
			return fmt.Errorf("GR-off route watcher failed: %w", evt.Err)
		}

		if evt.Removed {
			dropped = true
			cancelWatch()

			break
		}
	}

	if !dropped {
		slog.Error("route did not drop under GR off", "err", errBGPGRRouteNotDroppedWhenOff)

		return errBGPGRRouteNotDroppedWhenOff
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		return fmt.Errorf("wait healthy after GR-off restart: %w", err)
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("0.0.0.0/0")); err != nil {
		return fmt.Errorf("wait IPv4 default route recovery after GR-off restart: %w", err)
	}

	if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
		return fmt.Errorf("wait IPv6 default route recovery after GR-off restart: %w", err)
	}

	return nil
}

func restoreBGPGRAwareBIRD(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	if err := host.ReconfigureBIRD(ctx, probeNamespace, baseBIRDConf); err != nil {
		slog.Error("restore GR-aware BIRD config failed", "err", err)

		return fmt.Errorf("restore GR-aware BIRD config: %w", err)
	}

	return nil
}

func validateColdBootJournal(journal string) error {
	if strings.Contains(journal, localRestartingColdMarker) {
		slog.Error(
			"cold boot journal reported LocalRestarting",
			"err",
			errBGPGRColdBootLocalRestarting,
		)

		return errBGPGRColdBootLocalRestarting
	}

	return nil
}
