package ovs

// Full card reboot scenario (MWAN-775) verifies that rebooting only the
// BlueField-2 Arm Linux card via sudo systemctl reboot recovers cleanly with
// zero systemd ordering cycles, automatic mwan-daemon and br-mwan OpenFlow
// rule restoration, automatic BGP default route recovery on probe, and
// dual-stack UDP forwarding with zero packet loss and >= 90% OVS-DOCA hardware
// offload at MTU 1500 and 1600.
//
// Example:
//
//	Running full-card-reboot reads /proc/sys/kernel/random/boot_id, reboots
//	the BlueField-2 card over SSH, waits for a new boot_id, checks for zero
//	systemd ordering cycles, waits for br-mwan flows and BGP default routes,
//	and verifies dual-stack UDP streams at MTU 1500 and 1600.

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
	fullCardRebootID       = "full-card-reboot"
	cardRebootTimeout      = 4 * time.Minute
	cardRebootPollInterval = 2 * time.Second
	cardRebootMaxPolls     = 120

	portCardRebootProbeV4 = 47001
	portCardRebootISPV4   = 48001
	portCardRebootProbeV6 = 47002
	portCardRebootISPV6   = 48002
	portCardRebootProbeIn = 47003
	portCardRebootISPIn   = 48003
)

var errCardRebootTimeout = errors.New("BlueField-2 card did not come back with a new boot_id")

type cardRebootTiming struct {
	rebootTimeout time.Duration
	pollInterval  time.Duration
	maxPolls      int
	after         func(ctx context.Context, dur time.Duration) error
	flowTiming    bgpFlowTiming
}

func defaultCardRebootTiming() cardRebootTiming {
	return cardRebootTiming{
		rebootTimeout: cardRebootTimeout,
		pollInterval:  cardRebootPollInterval,
		maxPolls:      cardRebootMaxPolls,
		after:         sleepWithContext,
		flowTiming:    defaultBGPFlowTiming(),
	}
}

// FullCardReboot returns the full-card-reboot
// scenario definition (MWAN-775).
//
// Callstack: cli > tests > [full-card-reboot]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newCardRebootAction (reboot_card.go)
//
// What it does:
//  1. Installs the single-ISP static-BGP OVS
//     config on BlueField-2 and starts BIRD in
//     probe.
//  2. Reboots the BlueField-2 Arm Linux card
//     over SSH, waits for a new kernel boot_id,
//     checks for zero systemd ordering cycles,
//     and waits for mwan-daemon health, br-mwan
//     OpenFlow rules, and BGP default routes.
//  3. Runs four dual-stack UDP streams at MTU
//     1500 and 1600 and verifies zero packet loss
//     and >= 90% OVS-DOCA hardware offload.
//
// Example:
//
//	The returned Test has ID "full-card-reboot",
//	reboots the card before traffic, and watches
//	routes after reboot recovery.
func FullCardReboot() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: fullCardRebootID,
		summary: "Reboot BlueField-2 card, verify zero systemd ordering cycles and automatic " +
			"OVS/BGP recovery with zero loss and >= 90% offload",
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
			portProbeV4:   portCardRebootProbeV4,
			portISPV4:     portCardRebootISPV4,
			portProbeV6:   portCardRebootProbeV6,
			portISPV6:     portCardRebootISPV6,
			portProbeV6In: portCardRebootProbeIn,
			portISPV6In:   portCardRebootISPIn,
		},
		action: newCardRebootAction(defaultCardRebootTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newCardRebootAction(
	timing cardRebootTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		beforeBootID, err := gatewayClient.BootID(ctx)
		if err != nil {
			slog.Error("read boot_id before card reboot failed", "err", err)

			return fmt.Errorf("read boot_id before reboot: %w", err)
		}

		if err := gatewayClient.RebootCard(ctx); err != nil {
			slog.Error("initiate BlueField-2 card reboot failed", "err", err)

			return fmt.Errorf("reboot BlueField-2 card: %w", err)
		}

		if err := waitNewBootID(ctx, gatewayClient, beforeBootID, timing); err != nil {
			return err
		}

		if err := gatewayClient.CheckSystemdOrderingCycles(ctx); err != nil {
			slog.Error("systemd ordering cycle check failed after reboot", "err", err)

			return fmt.Errorf("check systemd ordering cycles: %w", err)
		}

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after card reboot failed", "err", err)

			return fmt.Errorf("wait healthy after card reboot: %w", err)
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"br-mwan IPv4 NAT44 and IPv6 NPTv6 flows recovered after card reboot",
			timing.flowTiming,
			hasSpeedNetworkOpenFlowRules,
		); err != nil {
			return err
		}

		ipv4Default := netip.MustParsePrefix("0.0.0.0/0")
		ipv6Default := netip.MustParsePrefix("::/0")

		for _, prefix := range []netip.Prefix{ipv4Default, ipv6Default} {
			if err := host.WaitRoute(ctx, probeNamespace, prefix); err != nil {
				slog.Error(
					"wait BGP route restored after card reboot failed",
					"prefix",
					prefix,
					"err",
					err,
				)

				return fmt.Errorf("wait route %s after card reboot: %w", prefix, err)
			}
		}

		return nil
	}
}

func waitNewBootID(
	ctx context.Context,
	gatewayClient runner.Gateway,
	beforeBootID string,
	timing cardRebootTiming,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timing.rebootTimeout)
	defer cancel()

	var lastErr error

	for attempt := range timing.maxPolls {
		afterBootID, err := gatewayClient.BootID(waitCtx)
		if err == nil && afterBootID != "" && afterBootID != beforeBootID {
			return nil
		}

		if err != nil {
			lastErr = err
		}

		if attempt+1 == timing.maxPolls {
			break
		}

		if err := timing.after(waitCtx, timing.pollInterval); err != nil {
			slog.Error("wait for card reboot canceled", "err", err)

			return fmt.Errorf("%w: %w", errCardRebootTimeout, err)
		}
	}

	slog.Error(
		"BlueField-2 card did not return with new boot_id",
		"before_boot_id",
		beforeBootID,
		"last_err",
		lastErr,
		"err",
		errCardRebootTimeout,
	)

	if lastErr != nil {
		return fmt.Errorf("%w: %w", errCardRebootTimeout, lastErr)
	}

	return errCardRebootTimeout
}
