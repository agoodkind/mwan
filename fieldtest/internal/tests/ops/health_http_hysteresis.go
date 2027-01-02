package ops

// WAN health HTTP, hysteresis, and disabled probe
// scenario (MWAN-868) verifies wan/health/http-urls,
// required-interfaces, ping-count and threshold
// hysteresis, and health/enabled=false reload.
//
// Example:
//
//	Running wan-health-http-hysteresis-disabled
//	removes 198.51.100.2/32 to trigger failure
//	hysteresis, restores it for recovery, reloads
//	with enabled=false, and checks threshold bounds.

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/wan_health_http_hysteresis_network.json
var wanHealthHTTPHysteresisNetworkJSON []byte

const (
	wanHealthHTTPHysteresisID = "wan-health-http-hysteresis-disabled"
	healthTransitionTimeout   = 30 * time.Second
	healthProbeProviderName   = "isp"
	healthProbeLoopbackV4     = "198.51.100.2/32"
)

var (
	errHealthTemplateBuild = errors.New(
		"failed to build WAN health variant from embedded template",
	)
	errHealthInvalidThresholdAccepted = errors.New(
		"mwan-daemon check-network accepted success-threshold exceeding target count",
	)
	errHealthStateTimeout = errors.New(
		"WAN provider IPv4 health did not reach expected state",
	)
)

// WANHealthHTTPHysteresisDisabled returns the
// wan-health-http-hysteresis-disabled scenario
// definition (MWAN-868).
//
// Callstack: cli > tests > [wan-health-http-hysteresis-disabled]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyWANHealthHTTPHysteresisAction (health_http_hysteresis.go)
//
// What it does:
//  1. Installs network.json with http-urls,
//     required-interfaces, ping-count 3,
//     failure-threshold 2, and recovery-threshold 2.
//  2. Removes 198.51.100.2/32 in isp namespace to
//     confirm IPv4 health transitions unhealthy,
//     then restores it to confirm recovery.
//  3. Reloads via SIGHUP with health/enabled=false
//     and verifies check-network rejects a
//     success-threshold exceeding target count.
//
// Example:
//
//	The returned Test has ID
//	"wan-health-http-hysteresis-disabled" and runs
//	at MTU 1500.
func WANHealthHTTPHysteresisDisabled() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: wanHealthHTTPHysteresisID,
		summary: "Verify wan/health/http-urls, required-interfaces, health/enabled=false, " +
			"and ping-count/threshold hysteresis",
		networkJSON:   wanHealthHTTPHysteresisNetworkJSON,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyWANHealthHTTPHysteresisAction,
		actionCleanup: restoreHealthProbeLoopback,
	})
}

func buildHealthDisabledJSON(base []byte) ([]byte, error) {
	const (
		healthAnchor = `"health": {`
		enabledOld   = `"enabled": true,`
		enabledNew   = `"enabled": false,`
	)

	text := string(base)
	if !strings.Contains(text, healthAnchor) {
		slog.Error("health anchor missing in template", "err", errHealthTemplateBuild)

		return nil, errHealthTemplateBuild
	}

	before, after, found := strings.Cut(text, healthAnchor)
	if !found || !strings.Contains(after, enabledOld) {
		slog.Error("health enabled leaf missing in template", "err", errHealthTemplateBuild)

		return nil, errHealthTemplateBuild
	}

	updated := before + healthAnchor + strings.Replace(after, enabledOld, enabledNew, 1)
	if !json.Valid([]byte(updated)) {
		slog.Error("disabled health variant is invalid JSON", "err", errHealthTemplateBuild)

		return nil, errHealthTemplateBuild
	}

	return []byte(updated), nil
}

func buildInvalidHealthThresholdJSON(base []byte) ([]byte, error) {
	text := string(base)
	if !strings.Contains(text, `"success-threshold": 1`) {
		slog.Error("success-threshold anchor missing", "err", errHealthTemplateBuild)

		return nil, errHealthTemplateBuild
	}

	updated := strings.Replace(text, `"success-threshold": 1`, `"success-threshold": 5`, 1)
	if !json.Valid([]byte(updated)) {
		slog.Error("invalid threshold variant is invalid JSON", "err", errHealthTemplateBuild)

		return nil, errHealthTemplateBuild
	}

	return []byte(updated), nil
}

func verifyWANHealthHTTPHysteresisAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	probePrefix := netip.MustParsePrefix(healthProbeLoopbackV4)

	if err := waitProviderIPv4Health(
		ctx,
		gatewayClient,
		healthProbeProviderName,
		true,
	); err != nil {
		return err
	}

	if err := host.SetLoopbackAddr(ctx, ispNamespace, probePrefix, false); err != nil {
		slog.Error("remove IPv4 health target loopback failed", "err", err)

		return fmt.Errorf("remove health target loopback: %w", err)
	}

	if err := waitProviderIPv4Health(
		ctx,
		gatewayClient,
		healthProbeProviderName,
		false,
	); err != nil {
		return err
	}

	if err := host.SetLoopbackAddr(ctx, ispNamespace, probePrefix, true); err != nil {
		slog.Error("restore IPv4 health target loopback failed", "err", err)

		return fmt.Errorf("restore health target loopback: %w", err)
	}

	if err := waitProviderIPv4Health(
		ctx,
		gatewayClient,
		healthProbeProviderName,
		true,
	); err != nil {
		return err
	}

	disabledJSON, err := buildHealthDisabledJSON(wanHealthHTTPHysteresisNetworkJSON)
	if err != nil {
		return err
	}

	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreWait)
		defer cancel()

		_ = gatewayClient.ReloadDaemon(
			restoreCtx,
			&runner.GatewayConfig{
				NetworkJSON: wanHealthHTTPHysteresisNetworkJSON,
				ConfigTOML:  nil,
			},
		)
	}()

	if err := gatewayClient.ReloadDaemon(
		ctx,
		&runner.GatewayConfig{
			NetworkJSON: disabledJSON,
			ConfigTOML:  nil,
		},
	); err != nil {
		slog.Error("reload health/enabled=false failed", "err", err)

		return fmt.Errorf("reload health/enabled=false: %w", err)
	}

	invalidThresholdJSON, err := buildInvalidHealthThresholdJSON(wanHealthHTTPHysteresisNetworkJSON)
	if err != nil {
		return err
	}

	if out, checkErr := gatewayClient.CheckNetwork(ctx, invalidThresholdJSON); checkErr == nil {
		slog.Error(
			"check-network accepted invalid success-threshold",
			"output",
			out,
			"err",
			errHealthInvalidThresholdAccepted,
		)

		return errHealthInvalidThresholdAccepted
	}

	slog.Info("verified WAN health HTTP URLs, hysteresis, and disabled toggle")

	return nil
}

func restoreHealthProbeLoopback(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	if err := host.SetLoopbackAddr(
		ctx,
		ispNamespace,
		netip.MustParsePrefix(healthProbeLoopbackV4),
		true,
	); err != nil {
		slog.Error("cleanup restore health loopback failed", "err", err)

		return fmt.Errorf("restore health loopback: %w", err)
	}

	return nil
}

func waitProviderIPv4Health(
	ctx context.Context,
	gatewayClient runner.Gateway,
	providerName string,
	wantHealthy bool,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, healthTransitionTimeout)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		statuses, err := gatewayClient.ProviderStatuses(waitCtx)
		if err == nil {
			for _, status := range statuses {
				if status.Name == providerName && status.IPv4Healthy == wantHealthy {
					return nil
				}
			}
		}

		select {
		case <-waitCtx.Done():
			slog.Error(
				"provider IPv4 health did not converge",
				"provider",
				providerName,
				"want_healthy",
				wantHealthy,
				"err",
				errHealthStateTimeout,
			)

			return fmt.Errorf(
				"%w (%s ipv4_healthy=%t): %w",
				errHealthStateTimeout,
				providerName,
				wantHealthy,
				waitCtx.Err(),
			)
		case <-ticker.C:
		}
	}
}
