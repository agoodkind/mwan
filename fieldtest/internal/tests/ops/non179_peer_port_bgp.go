package ops

// WAN BGP non-179 peer port scenario (MWAN-872)
// verifies that wan/bgp-session/peer-port accepts
// non-179 TCP ports across live install and SIGHUP
// reload while rejecting port 0.
//
// Example:
//
//	Running wan-bgp-non179-peer-port installs
//	peer-port 1179, reloads to 2179 via SIGHUP, and
//	confirms check-network rejects peer-port 0.

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/wan_bgp_non179_network.json
var wanBGPNon179NetworkJSON []byte

const wanBGPNon179PeerPortID = "wan-bgp-non179-peer-port"

var (
	errWANBGPPortTemplateBuild = errors.New(
		"failed to build WAN BGP peer-port variant from embedded template",
	)
	errWANBGPInvalidPortAccepted = errors.New(
		"mwan-daemon check-network accepted invalid WAN BGP peer-port 0",
	)
)

// WANBGPNon179PeerPort returns the
// wan-bgp-non179-peer-port scenario definition
// (MWAN-872).
//
// Callstack: cli > tests > [wan-bgp-non179-peer-port]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyWANBGPNon179PortAction (non179_peer_port_bgp.go)
//
// What it does:
//  1. Installs network.json with
//     wan/bgp-session/peer-port set to 1179.
//  2. Reloads peer-port to 2179 via SIGHUP without
//     restarting mwan-daemon.
//  3. Verifies check-network rejects peer-port 0.
//
// Example:
//
//	The returned Test has ID
//	"wan-bgp-non179-peer-port" and runs at MTU 1500.
func WANBGPNon179PeerPort() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id:            wanBGPNon179PeerPortID,
		summary:       "Verify wan/bgp-session/peer-port accepts non-179 ports and rejects port 0",
		networkJSON:   wanBGPNon179NetworkJSON,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyWANBGPNon179PortAction,
		actionCleanup: nil,
	})
}

func replaceWANBGPPeerPort(base []byte, port int) ([]byte, error) {
	text := string(base)
	if !strings.Contains(text, `"peer-port": 1179`) {
		slog.Error("peer-port template anchor missing", "err", errWANBGPPortTemplateBuild)

		return nil, errWANBGPPortTemplateBuild
	}

	updated := strings.Replace(text, `"peer-port": 1179`, fmt.Sprintf(`"peer-port": %d`, port), 1)
	if !json.Valid([]byte(updated)) {
		slog.Error(
			"mutated peer-port JSON invalid",
			"port",
			port,
			"err",
			errWANBGPPortTemplateBuild,
		)

		return nil, errWANBGPPortTemplateBuild
	}

	return []byte(updated), nil
}

func verifyWANBGPNon179PortAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, wanBGPNon179NetworkJSON); err != nil {
		return fmt.Errorf("check-network peer-port 1179: %w", err)
	}

	const (
		reloadedPeerPort = 2179
		invalidPeerPort  = 0
	)

	reloadedJSON, err := replaceWANBGPPeerPort(wanBGPNon179NetworkJSON, reloadedPeerPort)
	if err != nil {
		return err
	}

	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreWait)
		defer cancel()

		_ = gatewayClient.ReloadDaemon(
			restoreCtx,
			&runner.GatewayConfig{
				NetworkJSON: wanBGPNon179NetworkJSON,
				ConfigTOML:  nil,
			},
		)
	}()

	if err := gatewayClient.ReloadDaemon(
		ctx,
		&runner.GatewayConfig{
			NetworkJSON: reloadedJSON,
			ConfigTOML:  nil,
		},
	); err != nil {
		return fmt.Errorf("reload peer-port 2179: %w", err)
	}

	invalidJSON, err := replaceWANBGPPeerPort(wanBGPNon179NetworkJSON, invalidPeerPort)
	if err != nil {
		return err
	}

	if out, checkErr := gatewayClient.CheckNetwork(ctx, invalidJSON); checkErr == nil {
		slog.Error(
			"check-network accepted peer-port 0",
			"output",
			out,
			"err",
			errWANBGPInvalidPortAccepted,
		)

		return errWANBGPInvalidPortAccepted
	}

	slog.Info("verified WAN BGP non-179 peer-port configuration and reload")

	return nil
}
