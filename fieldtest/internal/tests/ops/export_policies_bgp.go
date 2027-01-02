package ops

// WAN BGP export policies scenario (MWAN-866)
// verifies wan/bgp-session/export fields (always,
// backup, backup-for, med, local-preference,
// prepend-count, community, large-community) via
// live config installation, SIGHUP reload, and
// offline YANG check-network validation.
//
// Example:
//
//	Running wan-bgp-export-policies installs an OVS
//	export policy with mode always, validates a
//	kernel backup-for policy, and confirms invalid
//	backup/always combinations fail check-network.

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

//go:embed configs/wan_bgp_export_ovs_network.json
var wanBGPExportOVSNetworkJSON []byte

//go:embed configs/wan_bgp_export_kernel_network.json
var wanBGPExportKernelNetworkJSON []byte

const wanBGPExportPoliciesID = "wan-bgp-export-policies"

var (
	errWANBGPExportTemplateBuild = errors.New(
		"failed to build WAN BGP export policy variant from embedded template",
	)
	errWANBGPExportInvalidAccepted = errors.New(
		"mwan-daemon check-network accepted an invalid WAN BGP export policy",
	)
)

type invalidConfigVariant struct {
	name    string
	payload []byte
}

// WANBGPExportPolicies returns the
// wan-bgp-export-policies scenario definition
// (MWAN-866).
//
// Callstack: cli > tests > [wan-bgp-export-policies]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyWANBGPExportPoliciesAction (export_policies_bgp.go)
//
// What it does:
//  1. Installs an OVS network.json with
//     wan/bgp-session/export mode always, med,
//     local-preference, prepend-count, community,
//     and large-community.
//  2. Reloads updated med, local-preference, and
//     prepend-count values via SIGHUP.
//  3. Verifies check-network accepts a kernel
//     document using mode backup + backup-for, and
//     rejects invalid backup-for combinations.
//
// Example:
//
//	The returned Test has ID
//	"wan-bgp-export-policies" and runs at MTU 1500.
func WANBGPExportPolicies() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: wanBGPExportPoliciesID,
		summary: "Verify wan/bgp-session/export policies (always, backup, backup-for, " +
			"med, local-preference, prepend-count, community, large-community)",
		networkJSON:   wanBGPExportOVSNetworkJSON,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyWANBGPExportPoliciesAction,
		actionCleanup: nil,
	})
}

func buildWANBGPExportReloadJSON(base []byte) ([]byte, error) {
	text := string(base)
	if !strings.Contains(text, `"med": 100`) ||
		!strings.Contains(text, `"local-preference": 200`) ||
		!strings.Contains(text, `"prepend-count": 2`) {
		slog.Error("export policy reload template mismatch", "err", errWANBGPExportTemplateBuild)

		return nil, errWANBGPExportTemplateBuild
	}

	updated := strings.Replace(text, `"med": 100`, `"med": 250`, 1)
	updated = strings.Replace(updated, `"local-preference": 200`, `"local-preference": 180`, 1)
	updated = strings.Replace(updated, `"prepend-count": 2`, `"prepend-count": 3`, 1)

	if !json.Valid([]byte(updated)) {
		slog.Error("export policy reload JSON invalid", "err", errWANBGPExportTemplateBuild)

		return nil, errWANBGPExportTemplateBuild
	}

	return []byte(updated), nil
}

func buildInvalidWANBGPExportVariants(
	ovsBase []byte,
	kernelBase []byte,
) ([]invalidConfigVariant, error) {
	ovsText := string(ovsBase)
	kernelText := string(kernelBase)

	ovsBackup := strings.Replace(
		ovsText,
		`"mode": "always",`,
		`"mode": "backup",`+"\n                  "+`"backup-for": ["isp"],`,
		1,
	)
	alwaysWithBackupFor := strings.Replace(
		ovsText,
		`"mode": "always",`,
		`"mode": "always",`+"\n                  "+`"backup-for": ["isp"],`,
		1,
	)
	backupMissingBackupFor := strings.Replace(
		kernelText,
		"\"backup-for\": [\"transit-a\"],\n",
		"",
		1,
	)

	candidates := []invalidConfigVariant{
		{name: "ovs-backup-mode-rejected", payload: []byte(ovsBackup)},
		{name: "always-with-backup-for-rejected", payload: []byte(alwaysWithBackupFor)},
		{name: "backup-without-backup-for-rejected", payload: []byte(backupMissingBackupFor)},
	}

	for _, variant := range candidates {
		if !json.Valid(variant.payload) {
			slog.Error(
				"invalid WAN BGP export variant JSON",
				"variant",
				variant.name,
				"err",
				errWANBGPExportTemplateBuild,
			)

			return nil, fmt.Errorf("%w (%s)", errWANBGPExportTemplateBuild, variant.name)
		}
	}

	return candidates, nil
}

func verifyWANBGPExportPoliciesAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, wanBGPExportOVSNetworkJSON); err != nil {
		return fmt.Errorf("check-network OVS export policy: %w", err)
	}

	if _, err := gatewayClient.CheckNetwork(ctx, wanBGPExportKernelNetworkJSON); err != nil {
		return fmt.Errorf("check-network kernel backup-for export policy: %w", err)
	}

	reloadedJSON, err := buildWANBGPExportReloadJSON(wanBGPExportOVSNetworkJSON)
	if err != nil {
		return err
	}

	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreWait)
		defer cancel()

		_ = gatewayClient.ReloadDaemon(
			restoreCtx,
			&runner.GatewayConfig{
				NetworkJSON: wanBGPExportOVSNetworkJSON,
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
		return fmt.Errorf("reload updated WAN BGP export policy: %w", err)
	}

	invalidVariants, err := buildInvalidWANBGPExportVariants(
		wanBGPExportOVSNetworkJSON,
		wanBGPExportKernelNetworkJSON,
	)
	if err != nil {
		return err
	}

	for _, variant := range invalidVariants {
		if out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload); checkErr == nil {
			slog.Error(
				"check-network accepted invalid WAN BGP export variant",
				"variant",
				variant.name,
				"output",
				out,
				"err",
				errWANBGPExportInvalidAccepted,
			)

			return fmt.Errorf("%w: %s", errWANBGPExportInvalidAccepted, variant.name)
		}
	}

	slog.Info("verified WAN BGP export policies", "invalid_rejected", len(invalidVariants))

	return nil
}
