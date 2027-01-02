package ops

// Management service allowed-source scenario
// (MWAN-871) verifies that
// steering-group/firewall/management-service
// allowed-source prefixes compile into inet
// mwan_filter, update live on SIGHUP reload, and
// reject invalid CIDR entries.
//
// Example:
//
//	Running management-service-allowed-source
//	installs TCP 50052 restricted to 192.0.2.0/24
//	and 2001:db8:ffff::/48, reloads to
//	198.51.100.0/24, and verifies nftables matches.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/management_service_allowed_source_network.json
var managementServiceAllowedSourceNetworkJSON []byte

const (
	managementServiceAllowedSourceID = "management-service-allowed-source"

	mgmtProbePort       = 50052
	allowedSourceV4Init = "192.0.2.0/24"
	allowedSourceV6Init = "2001:db8:ffff::/48"
	allowedSourceV4Next = "198.51.100.0/24"
	allowedSourceBad    = "not-a-cidr"
)

var (
	errAllowedSourceTemplateBuild = errors.New(
		"failed to build management-service allowed-source variant from base template",
	)
	errAllowedSourceMissingRule = errors.New(
		"inet mwan_filter missing expected management-service allowed-source rule",
	)
	errAllowedSourceStaleRule = errors.New(
		"inet mwan_filter retained stale allowed-source rule after SIGHUP reload",
	)
	errAllowedSourceInvalidAccepted = errors.New(
		"mwan-daemon check-network accepted invalid management-service allowed-source",
	)
)

// ManagementServiceAllowedSource returns the
// management-service-allowed-source scenario
// definition (MWAN-871).
//
// Callstack: cli > tests > [management-service-allowed-source]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyAllowedSourceAction (management_service_allowed_source.go)
//
// What it does:
//  1. Installs network.json with TCP port 50052
//     restricted to allowed-source prefixes
//     192.0.2.0/24 and 2001:db8:ffff::/48.
//  2. Verifies inet mwan_filter emits source-CIDR
//     accept rules for both prefixes on oob_net0
//     without a wildcard TCP 50052 accept rule.
//  3. Reloads via SIGHUP to 198.51.100.0/24 and
//     confirms the new rule replaces the old ones,
//     then verifies check-network rejects an
//     invalid allowed-source prefix.
//
// Example:
//
//	The returned Test has ID
//	"management-service-allowed-source" and runs
//	at MTU 1500.
func ManagementServiceAllowedSource() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: managementServiceAllowedSourceID,
		summary: "Verify steering-group/firewall/management-service allowed-source " +
			"filtering compiles into nftables, reloads cleanly, and rejects invalid CIDRs",
		networkJSON:   managementServiceAllowedSourceNetworkJSON,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyAllowedSourceAction,
		actionCleanup: nil,
	})
}

func buildAllowedSourceNetworkJSON(base []byte, sources []string) ([]byte, error) {
	const anchor = `{ "protocol": "tcp", "port": 50051 }`

	baseText := string(base)
	if !strings.Contains(baseText, anchor) {
		return nil, errAllowedSourceTemplateBuild
	}

	quoted := make([]string, 0, len(sources))
	for _, src := range sources {
		quoted = append(quoted, fmt.Sprintf("%q", src))
	}

	replacement := anchor + ",\n" +
		fmt.Sprintf(
			`          { "protocol": "tcp", "port": %d, "allowed-source": [%s] }`,
			mgmtProbePort,
			strings.Join(quoted, ", "),
		)

	return []byte(strings.Replace(baseText, anchor, replacement, 1)), nil
}

func verifyAllowedSourceAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	inspector, hasInspector := gatewayClient.(runner.FirewallInspector)
	if !hasInspector {
		return errFirewallInspectorUnavailable
	}

	initialTable, err := inspector.DumpFirewallTable(ctx, nftFamilyInet, nftTableMWANFilter)
	if err != nil {
		return fmt.Errorf("dump initial inet mwan_filter: %w", err)
	}

	if err := validateAllowedSourceTable(
		initialTable,
		[]string{allowedSourceV4Init, allowedSourceV6Init},
		nil,
	); err != nil {
		return err
	}

	updatedJSON, err := buildAllowedSourceNetworkJSON(
		baseNetworkJSON,
		[]string{allowedSourceV4Next},
	)
	if err != nil {
		return err
	}

	defer func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreWait)
		defer cancel()

		_ = gatewayClient.ReloadDaemon(
			restoreCtx,
			&runner.GatewayConfig{
				NetworkJSON: managementServiceAllowedSourceNetworkJSON,
				ConfigTOML:  nil,
			},
		)
	}()

	if err := gatewayClient.ReloadDaemon(
		ctx,
		&runner.GatewayConfig{
			NetworkJSON: updatedJSON,
			ConfigTOML:  nil,
		},
	); err != nil {
		return fmt.Errorf("reload updated allowed-source config: %w", err)
	}

	reloadedTable, err := inspector.DumpFirewallTable(ctx, nftFamilyInet, nftTableMWANFilter)
	if err != nil {
		return fmt.Errorf("dump reloaded inet mwan_filter: %w", err)
	}

	if err := validateAllowedSourceTable(
		reloadedTable,
		[]string{allowedSourceV4Next},
		[]string{allowedSourceV4Init, allowedSourceV6Init},
	); err != nil {
		return err
	}

	invalidJSON, err := buildAllowedSourceNetworkJSON(
		baseNetworkJSON,
		[]string{allowedSourceBad},
	)
	if err != nil {
		return err
	}

	if out, checkErr := gatewayClient.CheckNetwork(ctx, invalidJSON); checkErr == nil {
		slog.Error(
			"check-network accepted invalid allowed-source",
			"output",
			out,
			"err",
			errAllowedSourceInvalidAccepted,
		)

		return errAllowedSourceInvalidAccepted
	}

	slog.Info("verified management-service allowed-source filtering and reload")

	return nil
}

func validateAllowedSourceTable(
	tableText string,
	wantSources []string,
	forbiddenSources []string,
) error {
	portToken := fmt.Sprintf("tcp dport %d", mgmtProbePort)
	mgmtToken := `iifname "` + mgmtInterfaceName + `"`

	found := make(map[string]bool, len(wantSources))

	for line := range strings.Lines(tableText) {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, portToken) || !strings.Contains(trimmed, "accept") {
			continue
		}

		if !strings.Contains(trimmed, mgmtToken) {
			slog.Error(
				"management-service rule outside management interface",
				"rule",
				trimmed,
				"err",
				errAllowedSourceMissingRule,
			)

			return fmt.Errorf(
				"%w: rule outside %s: %s",
				errAllowedSourceMissingRule,
				mgmtInterfaceName,
				trimmed,
			)
		}

		if !strings.Contains(trimmed, "ip saddr ") && !strings.Contains(trimmed, "ip6 saddr ") {
			slog.Error(
				"wildcard management-service rule found",
				"port",
				mgmtProbePort,
				"rule",
				trimmed,
				"err",
				errAllowedSourceMissingRule,
			)

			return fmt.Errorf(
				"%w: wildcard rule on port %d: %s",
				errAllowedSourceMissingRule,
				mgmtProbePort,
				trimmed,
			)
		}

		for _, src := range wantSources {
			if strings.Contains(trimmed, src) {
				found[src] = true
			}
		}

		for _, stale := range forbiddenSources {
			if strings.Contains(trimmed, stale) {
				slog.Error(
					"stale allowed-source rule retained after reload",
					"source",
					stale,
					"err",
					errAllowedSourceStaleRule,
				)

				return fmt.Errorf("%w: %s", errAllowedSourceStaleRule, stale)
			}
		}
	}

	for _, src := range wantSources {
		if !found[src] {
			slog.Error(
				"missing expected allowed-source rule",
				"source",
				src,
				"err",
				errAllowedSourceMissingRule,
			)

			return fmt.Errorf("%w: %s", errAllowedSourceMissingRule, src)
		}
	}

	return nil
}
