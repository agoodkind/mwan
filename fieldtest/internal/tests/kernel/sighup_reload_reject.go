package kernel

// SIGHUP reload and invalid config rejection
// scenario (MWAN-855) verifies live config reload
// without packet loss and intact kernel rules when
// an invalid config is rejected.
//
// Example:
//
//	Running kernel-sighup-reload-invalid-reject
//	applies an updated kernel config via SIGHUP,
//	rejects an invalid config, and confirms the
//	loaded network hash and streams stay intact.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/sighup_updated_network.json
var sighupUpdatedNetworkJSON []byte

//go:embed configs/sighup_invalid_network.json
var sighupInvalidNetworkJSON []byte

const (
	sighupReloadRejectID       = "kernel-sighup-reload-invalid-reject"
	sighupReloadRejectBasePort = 6380
	portSighupProbeV4          = 51971
	portSighupISPV4            = 52971
	portSighupProbeV6          = 51972
	portSighupISPV6            = 52972
	portSighupProbeV6In        = 51973
	portSighupISPV6In          = 52973
)

var (
	errInvalidConfigAccepted = errors.New("invalid kernel network.json was unexpectedly accepted")
	errHashChangedOnReject   = errors.New("loaded network hash changed after invalid config check")
)

// SIGHUPReloadInvalidReject returns the
// kernel-sighup-reload-invalid-reject scenario
// definition (MWAN-855).
//
// Callstack: cli > tests > [kernel-sighup-reload]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - singleISPPorts (shared.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Reloads a valid updated kernel config via
//     SIGHUP while dual-stack UDP streams run with
//     zero packet loss.
//  2. Submits an invalid kernel config to
//     CheckNetwork and verifies rejection while
//     confirming the loaded hash stays unchanged.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-sighup-reload-invalid-reject and checks
//	hitless SIGHUP reload and invalid rejection.
func SIGHUPReloadInvalidReject() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          sighupReloadRejectID,
		summary:     "Verify live SIGHUP config reload without packet loss and intact rules on invalid config",
		networkJSON: singleISPNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       singleISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portSighupProbeV4,
			portISPV4:     portSighupISPV4,
			portProbeV6:   portSighupProbeV6,
			portISPV6:     portSighupISPV6,
			portProbeV6In: portSighupProbeV6In,
			portISPV6In:   portSighupISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			sighupReloadRejectBasePort,
		),
		action:              sighupReloadRejectAction,
		actionBeforeTraffic: false,
		actionCleanup:       restoreSighupReloadCleanup,
		watchAfterAction:    false,
	})
}

func sighupReloadRejectAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	updatedCfg := runner.GatewayConfig{
		NetworkJSON: sighupUpdatedNetworkJSON,
		ConfigTOML:  baseConfigTOML,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &updatedCfg); err != nil {
		slog.Error("valid SIGHUP reload failed", "err", err)

		return fmt.Errorf("valid SIGHUP reload: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after valid SIGHUP failed", "err", err)

		return fmt.Errorf("wait healthy after valid SIGHUP: %w", err)
	}

	hashBefore, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read loaded network hash before invalid check failed", "err", err)

		return fmt.Errorf("read loaded network hash before invalid check: %w", err)
	}

	if _, err := gatewayClient.CheckNetwork(ctx, sighupInvalidNetworkJSON); err == nil {
		slog.Error("invalid kernel network.json accepted", "err", errInvalidConfigAccepted)

		return errInvalidConfigAccepted
	}

	hashAfter, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read loaded network hash after invalid check failed", "err", err)

		return fmt.Errorf("read loaded network hash after invalid check: %w", err)
	}

	if hashBefore != hashAfter {
		slog.Error(
			"loaded network hash changed after invalid check",
			"before",
			hashBefore,
			"after",
			hashAfter,
			"err",
			errHashChangedOnReject,
		)

		return fmt.Errorf("%w: %s != %s", errHashChangedOnReject, hashBefore, hashAfter)
	}

	return nil
}

func restoreSighupReloadCleanup(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	cfg := runner.GatewayConfig{
		NetworkJSON: singleISPNetworkJSON,
		ConfigTOML:  baseConfigTOML,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("restore single-ISP config after SIGHUP failed", "err", err)

		return fmt.Errorf("restore single-ISP config after SIGHUP: %w", err)
	}

	return nil
}
