package ops

// WAN BGP import filters and graceful-restart-time
// scenario (MWAN-867) verifies
// wan/bgp-session/import prefix-length filters
// (min-length, max-length) and
// graceful-restart-time across live install,
// SIGHUP reload, and schema range rejection.
//
// Example:
//
//	Running wan-bgp-import-and-gr-time installs
//	graceful-restart-time 120 with import prefix
//	length filters, reloads to 60 and max-length 56,
//	and confirms out-of-range values fail check.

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

//go:embed configs/wan_bgp_import_gr_network.json
var wanBGPImportGRNetworkJSON []byte

const wanBGPImportGRTimeID = "wan-bgp-import-and-gr-time"

var (
	errWANBGPImportGRTemplateBuild = errors.New(
		"failed to build WAN BGP import/GR variant from embedded template",
	)
	errWANBGPImportGRInvalidAccepted = errors.New(
		"mwan-daemon check-network accepted out-of-range WAN BGP import or GR setting",
	)
)

// WANBGPImportAndGRTime returns the
// wan-bgp-import-and-gr-time scenario definition
// (MWAN-867).
//
// Callstack: cli > tests > [wan-bgp-import-and-gr-time]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyWANBGPImportGRAction (import_gr_bgp.go)
//
// What it does:
//  1. Installs network.json with
//     graceful-restart-time 120 and import filters
//     on ::/0 and 2001:db8::/32.
//  2. Reloads graceful-restart-time to 60 and
//     max-length to 56 via SIGHUP.
//  3. Verifies check-network rejects
//     graceful-restart-time 0, 4096, and
//     max-length 129.
//
// Example:
//
//	The returned Test has ID
//	"wan-bgp-import-and-gr-time" and runs at
//	MTU 1500.
func WANBGPImportAndGRTime() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: wanBGPImportGRTimeID,
		summary: "Verify wan/bgp-session/import prefix-length filters " +
			"(min-length, max-length) and graceful-restart-time",
		networkJSON:   wanBGPImportGRNetworkJSON,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyWANBGPImportGRAction,
		actionCleanup: nil,
	})
}

func buildWANBGPImportGRReloadJSON(base []byte) ([]byte, error) {
	text := string(base)
	if !strings.Contains(text, `"graceful-restart-time": 120`) ||
		!strings.Contains(text, `"max-length": 64`) {
		slog.Error("import/GR reload template mismatch", "err", errWANBGPImportGRTemplateBuild)

		return nil, errWANBGPImportGRTemplateBuild
	}

	updated := strings.Replace(
		text,
		`"graceful-restart-time": 120`,
		`"graceful-restart-time": 60`,
		1,
	)
	updated = strings.Replace(updated, `"max-length": 64`, `"max-length": 56`, 1)

	if !json.Valid([]byte(updated)) {
		slog.Error("import/GR reload JSON invalid", "err", errWANBGPImportGRTemplateBuild)

		return nil, errWANBGPImportGRTemplateBuild
	}

	return []byte(updated), nil
}

func buildInvalidWANBGPImportGRVariants(base []byte) ([]invalidConfigVariant, error) {
	text := string(base)

	variants := []invalidConfigVariant{
		{
			name: "gr-time-zero",
			payload: []byte(
				strings.Replace(
					text,
					`"graceful-restart-time": 120`,
					`"graceful-restart-time": 0`,
					1,
				),
			),
		},
		{
			name: "gr-time-above-4095",
			payload: []byte(
				strings.Replace(
					text,
					`"graceful-restart-time": 120`,
					`"graceful-restart-time": 4096`,
					1,
				),
			),
		},
		{
			name:    "import-max-length-129",
			payload: []byte(strings.Replace(text, `"max-length": 64`, `"max-length": 129`, 1)),
		},
	}

	for _, variant := range variants {
		if !json.Valid(variant.payload) {
			slog.Error(
				"invalid WAN BGP import/GR variant JSON",
				"variant",
				variant.name,
				"err",
				errWANBGPImportGRTemplateBuild,
			)

			return nil, fmt.Errorf("%w (%s)", errWANBGPImportGRTemplateBuild, variant.name)
		}
	}

	return variants, nil
}

func verifyWANBGPImportGRAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, wanBGPImportGRNetworkJSON); err != nil {
		return fmt.Errorf("check-network initial WAN BGP import/GR config: %w", err)
	}

	reloadedJSON, err := buildWANBGPImportGRReloadJSON(wanBGPImportGRNetworkJSON)
	if err != nil {
		return err
	}

	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreWait)
		defer cancel()

		_ = gatewayClient.ReloadDaemon(
			restoreCtx,
			&runner.GatewayConfig{
				NetworkJSON: wanBGPImportGRNetworkJSON,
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
		return fmt.Errorf("reload WAN BGP import/GR config: %w", err)
	}

	invalidVariants, err := buildInvalidWANBGPImportGRVariants(wanBGPImportGRNetworkJSON)
	if err != nil {
		return err
	}

	for _, variant := range invalidVariants {
		if out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload); checkErr == nil {
			slog.Error(
				"check-network accepted invalid WAN BGP import/GR variant",
				"variant",
				variant.name,
				"output",
				out,
				"err",
				errWANBGPImportGRInvalidAccepted,
			)

			return fmt.Errorf("%w: %s", errWANBGPImportGRInvalidAccepted, variant.name)
		}
	}

	slog.Info("verified WAN BGP import filters and graceful-restart-time")

	return nil
}
