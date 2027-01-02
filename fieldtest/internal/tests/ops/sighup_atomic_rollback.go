package ops

// SIGHUP atomic rollback scenario (MWAN-869)
// verifies that a rejected health-check or BGP
// SIGHUP reload rolls back all modules atomically,
// preserves LoadedNetworkHash and active BGP/OVS
// state, and raises the network_reload alert.
//
// Example:
//
//	Running sighup-atomic-rollback-health-bgp sends
//	two invalid SIGHUP configs (bad health threshold
//	and bad BGP hold timer) and verifies rollback
//	plus network_reload in mwan-daemon journal logs.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	sighupAtomicRollbackID   = "sighup-atomic-rollback-health-bgp"
	networkReloadAlertMarker = "network_reload"
	rollbackJournalLines     = 200
	rollbackBridgeName       = "br-mwan"
)

var (
	errRollbackTemplateBuild = errors.New(
		"failed to build rejected SIGHUP rollback variant from base template",
	)
	errRollbackHashChanged = errors.New(
		"rejected SIGHUP reload altered LoadedNetworkHash instead of rolling back",
	)
	errRollbackAlertMissing = errors.New(
		"daemon journal missing network_reload alert after rejected SIGHUP reload",
	)
	errRollbackBGPDisrupted = errors.New(
		"rejected SIGHUP reload disrupted active BGP session state",
	)
	errRollbackFlowsAltered = errors.New(
		"rejected SIGHUP reload altered active OpenFlow rules on br-mwan",
	)
)

// SIGHUPAtomicRollbackHealthBGP returns the
// sighup-atomic-rollback-health-bgp scenario
// definition (MWAN-869).
//
// Callstack: cli > tests > [sighup-atomic-rollback-health-bgp]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifySIGHUPAtomicRollbackAction (sighup_atomic_rollback.go)
//
// What it does:
//  1. Records baseline LoadedNetworkHash and active
//     br-mwan OpenFlow flow count.
//  2. Sends a rejected health-check SIGHUP reload
//     and a rejected BGP SIGHUP reload.
//  3. Verifies LoadedNetworkHash, br-mwan flows,
//     and BGP status remain intact after each
//     failure and that daemon journal logs record
//     the network_reload alert.
//  4. Restores the valid baseline network.json via
//     SIGHUP so network_reload resolves cleanly.
//
// Example:
//
//	The returned Test has ID
//	"sighup-atomic-rollback-health-bgp" and runs at
//	MTU 1500.
func SIGHUPAtomicRollbackHealthBGP() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: sighupAtomicRollbackID,
		summary: "Verify rejected health-check or BGP SIGHUP reload rolls back " +
			"all modules atomically and raises network_reload alert",
		networkJSON:   nil,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifySIGHUPAtomicRollbackAction,
		actionCleanup: nil,
	})
}

func buildRejectedSIGHUPVariants(base []byte) ([]invalidConfigVariant, error) {
	baseText := string(base)

	badHealth := strings.Replace(baseText, `"success-threshold": 1,`, `"success-threshold": 9,`, 1)

	const wanAnchor = `"required-interfaces": [` + "\n" +
		`              "enp3s0f0s12"` + "\n" +
		`            ]` + "\n" +
		`          }`

	badBGP := strings.Replace(
		baseText,
		wanAnchor,
		wanAnchor+`,
          "bgp-session": [
            {
              "name": "bad-timers",
              "peer-address": "2001:db8:30::ffff",
              "local-as": 64512,
              "remote-as": 64513,
              "keepalive": 30,
              "hold": 10,
              "route-metric": 300
            }
          ]`,
		1,
	)

	variants := []invalidConfigVariant{
		{name: "rejected-health-threshold", payload: []byte(badHealth)},
		{name: "rejected-bgp-hold-below-keepalive", payload: []byte(badBGP)},
	}

	for _, variant := range variants {
		if string(variant.payload) == baseText || !json.Valid(variant.payload) {
			slog.Error(
				"failed to build rejected SIGHUP variant",
				"variant",
				variant.name,
				"err",
				errRollbackTemplateBuild,
			)

			return nil, fmt.Errorf("%w (%s)", errRollbackTemplateBuild, variant.name)
		}
	}

	return variants, nil
}

func verifySIGHUPAtomicRollbackAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	journalReader, hasJournal := gatewayClient.(runner.DaemonJournalReader)
	if !hasJournal {
		return errJournalReaderUnavailable
	}

	variants, err := buildRejectedSIGHUPVariants(baseNetworkJSON)
	if err != nil {
		return err
	}

	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read baseline LoadedNetworkHash failed", "err", err)

		return fmt.Errorf("read baseline LoadedNetworkHash: %w", err)
	}

	beforeFlows, err := gatewayClient.DumpFlows(ctx, rollbackBridgeName)
	if err != nil {
		slog.Error("dump baseline flows failed", "bridge", rollbackBridgeName, "err", err)

		return fmt.Errorf("dump baseline flows on %s: %w", rollbackBridgeName, err)
	}

	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreWait)
		defer cancel()

		_ = gatewayClient.ReloadDaemon(
			restoreCtx,
			&runner.GatewayConfig{
				NetworkJSON: baseNetworkJSON,
				ConfigTOML:  nil,
			},
		)
	}()

	for _, variant := range variants {
		if err := verifyOneRejectedSIGHUP(
			ctx,
			gatewayClient,
			journalReader,
			variant,
			beforeHash,
			beforeFlows,
		); err != nil {
			return err
		}
	}

	if err := gatewayClient.ReloadDaemon(
		ctx,
		&runner.GatewayConfig{
			NetworkJSON: baseNetworkJSON,
			ConfigTOML:  nil,
		},
	); err != nil {
		slog.Error("restore baseline network.json via SIGHUP failed", "err", err)

		return fmt.Errorf("restore baseline network.json via SIGHUP: %w", err)
	}

	slog.Info("verified SIGHUP atomic rollback for health and BGP reloads")

	return nil
}

func verifyOneRejectedSIGHUP(
	ctx context.Context,
	gatewayClient runner.Gateway,
	journalReader runner.DaemonJournalReader,
	variant invalidConfigVariant,
	beforeHash string,
	beforeFlows string,
) error {
	_ = gatewayClient.ReloadDaemon(
		ctx,
		&runner.GatewayConfig{
			NetworkJSON: variant.payload,
			ConfigTOML:  nil,
		},
	)

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		return fmt.Errorf("read LoadedNetworkHash after %s: %w", variant.name, err)
	}

	if afterHash != beforeHash {
		slog.Error(
			"rejected SIGHUP altered LoadedNetworkHash",
			"variant",
			variant.name,
			"before",
			beforeHash,
			"after",
			afterHash,
			"err",
			errRollbackHashChanged,
		)

		return fmt.Errorf("%w (%s)", errRollbackHashChanged, variant.name)
	}

	bgpStatus, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		return fmt.Errorf("read BGPStatus after %s: %w", variant.name, err)
	}

	if !bgpStatus.Announcing || !bgpStatus.AllEstablished {
		slog.Error(
			"rejected SIGHUP disrupted BGP",
			"variant",
			variant.name,
			"err",
			errRollbackBGPDisrupted,
		)

		return fmt.Errorf("%w (%s)", errRollbackBGPDisrupted, variant.name)
	}

	afterFlows, err := gatewayClient.DumpFlows(ctx, rollbackBridgeName)
	if err != nil {
		return fmt.Errorf("dump flows after %s: %w", variant.name, err)
	}

	if countFlowLines(afterFlows) != countFlowLines(beforeFlows) {
		slog.Error(
			"rejected SIGHUP altered OpenFlow rules",
			"variant",
			variant.name,
			"err",
			errRollbackFlowsAltered,
		)

		return fmt.Errorf("%w (%s)", errRollbackFlowsAltered, variant.name)
	}

	journal, err := journalReader.ReadDaemonJournal(ctx, rollbackJournalLines)
	if err != nil {
		return fmt.Errorf("read daemon journal after %s: %w", variant.name, err)
	}

	if !strings.Contains(journal, networkReloadAlertMarker) {
		slog.Error(
			"network_reload alert missing after rejected SIGHUP",
			"variant",
			variant.name,
			"err",
			errRollbackAlertMissing,
		)

		return fmt.Errorf("%w (%s)", errRollbackAlertMissing, variant.name)
	}

	return nil
}

func countFlowLines(dump string) int {
	count := 0

	for line := range strings.Lines(dump) {
		if strings.Contains(line, "cookie=") {
			count++
		}
	}

	return count
}
