package ovs

// Frozen-card BFD failover scenario (MWAN-713) verifies that freezing
// mwan-daemon with SIGSTOP causes BIRD to detect BFD timeout and withdraw the
// IPv4 default route within 5 seconds, instead of waiting for the 90-second
// BGP hold timer.
//
// Example:
//
//	Running bfd-frozen-card verifies established BGP peers, freezes
//	mwan-daemon for 3 seconds, checks that 0.0.0.0/0 disappears in probe
//	within 5 seconds, and always thaws mwan-daemon before returning.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/bfd_frozen_card_config.toml
var bfdFrozenCardConfigTOML []byte

//go:embed configs/bfd_frozen_card_bird.conf
var bfdFrozenCardBIRDConf []byte

const (
	bfdFrozenCardID       = "bfd-frozen-card"
	bfdRouteRemovalLimit  = 5 * time.Second
	bfdFrozenHoldDuration = 3 * time.Second
	bfdThawTimeout        = 15 * time.Second
	mtuStandard           = 1500
	mtuJumbo              = 1600
)

var errBGPPeersNotEstablished = errors.New("BGP peers are not all established before freeze")

// BFDFrozenCard returns the bfd-frozen-card
// scenario definition (MWAN-713).
//
// Callstack: cli > tests > [bfd-frozen-card]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - speedGatewayPorts (udp_both_ways.go)
//
// What it does:
//  1. Installs static BGP peers with BFD
//     (300ms tx/rx, multiplier 3) and graceful
//     restart on BlueField-2 and BIRD in probe.
//  2. Freezes mwan-daemon with SIGSTOP for 3s
//     and guarantees SIGCONT thaw via defer.
//  3. Verifies BIRD withdraws 0.0.0.0/0 within
//     5 seconds via BFD timeout.
//
// Example:
//
//	The returned Test has ID "bfd-frozen-card"
//	and ExpectRouteRemovalWithin set to 5s.
func BFDFrozenCard() runner.Test {
	return runner.Test{
		ID:          bfdFrozenCardID,
		Summary:     "Verify BIRD withdraws the default route within 5s via BFD when mwan-daemon freezes",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: speedNetworkJSON,
			ConfigTOML:  bfdFrozenCardConfigTOML,
		},
		Ports:        speedGatewayPorts(),
		BIRDConfig:   bfdFrozenCardBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: bfdRouteRemovalLimit,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  nil,
		Action:                   bfdFrozenCardAction,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func bfdFrozenCardAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	status, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		slog.Error("read BGP status before freeze failed", "err", err)

		return fmt.Errorf("read BGP status before freeze: %w", err)
	}

	if !status.AllEstablished || len(status.Peers) == 0 {
		slog.Error(
			"BGP peers not established before freeze",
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

	if err := gatewayClient.FreezeDaemon(ctx); err != nil {
		slog.Error("freeze mwan-daemon failed", "err", err)

		return fmt.Errorf("freeze mwan-daemon: %w", err)
	}

	defer func() {
		thawCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bfdThawTimeout)
		defer cancel()

		if thawErr := gatewayClient.ThawDaemon(thawCtx); thawErr != nil {
			slog.Error("thaw mwan-daemon failed", "err", thawErr)
		}
	}()

	timer := time.NewTimer(bfdFrozenHoldDuration)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		slog.Error("wait for BFD route withdrawal canceled", "err", ctx.Err())

		return fmt.Errorf("wait for BFD route withdrawal: %w", ctx.Err())
	}
}
