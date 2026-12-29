package ovs

// Indirect group DHCP rejection scenario (MWAN-794) verifies that mwan-daemon
// rejects any configuration where an OpenFlow indirect group bucket references
// a DHCP lease value (${dhcpv4:isp}, ${dhcpv6-pd:isp}, or a delegated NPTv6
// connection) instead of turning that bucket into a drop, while keeping active
// forwarding and valid indirect groups intact across rejected SIGHUP reloads.
//
// Example:
//
//	Running ovs-group-indirect-reject-dhcp checks mwan-daemon check-network
//	and live SIGHUP reload against three invalid indirect-group configs while
//	dual-stack UDP traffic runs through valid indirect groups at MTU 1500 and
//	MTU 1600 with zero packet loss and >= 90% hardware offload.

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

//go:embed configs/ovs_group_indirect_reject_dhcp_network.json
var ovsGroupIndirectRejectDHCPNetworkJSON []byte

const (
	ovsGroupIndirectRejectDHCPID = "ovs-group-indirect-reject-dhcp"

	rejectIndirectMsgFragment = "an indirect group bucket cannot reference runtime placeholders"
	rejectIndirectRestoreWait = 30 * time.Second

	portRejectIndirectProbeV4   = 44401
	portRejectIndirectISPV4     = 45401
	portRejectIndirectProbeV6   = 44402
	portRejectIndirectISPV6     = 45402
	portRejectIndirectProbeV6In = 44403
	portRejectIndirectISPV6In   = 45403
)

var (
	errIndirectDHCPCheckAccepted = errors.New(
		"mwan-daemon check-network accepted an indirect group bucket referencing a DHCP lease",
	)
	errIndirectDHCPWrongReason = errors.New(
		"mwan-daemon check-network rejected config without expected indirect-bucket message",
	)
	errIndirectDHCPReloadAccepted = errors.New(
		"mwan-daemon SIGHUP reload changed LoadedNetworkHash for an invalid indirect bucket",
	)
	errIndirectDHCPGroupsAltered = errors.New(
		"rejected SIGHUP reload altered active OpenFlow indirect groups on br-mwan",
	)
	errIndirectDHCPVariantBuild = errors.New(
		"failed to build invalid indirect-group DHCP variant from embedded template",
	)
)

type invalidIndirectVariant struct {
	name    string
	payload []byte
}

// GroupIndirectRejectDHCP returns the
// ovs-group-indirect-reject-dhcp P0 scenario
// definition (MWAN-794).
//
// Callstack: cli > tests > [ovs-group-indirect-reject-dhcp]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - dhcpLeasePrefixChangePorts (dhcp_lease_prefix_change.go)
//   - verifyIndirectRejectDHCPAction (reject_indirect_dhcp.go)
//
// What it does:
//  1. Starts DHCPv4 (203.0.113.10/24) and
//     DHCPv6-PD (2001:db8:10::/48) responders
//     and installs a valid config with indirect
//     groups 1 and 2 forwarding to flow tables
//     21 and 22.
//  2. While dual-stack UDP streams pass through
//     those indirect groups, verifies
//     mwan-daemon check-network and live SIGHUP
//     reload reject ${dhcpv4:isp},
//     ${dhcpv6-pd:isp}, and delegated NPTv6
//     connection "isp" on indirect buckets while
//     preserving LoadedNetworkHash and br-mwan
//     groups.
//  3. Confirms zero packet loss, >= 90%
//     hardware offload, and zero BGP route
//     withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-group-indirect-reject-dhcp" and runs at
//	MTU 1500 and MTU 1600.
func GroupIndirectRejectDHCP() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: ovsGroupIndirectRejectDHCPID,
		summary: "Verify mwan-daemon rejects DHCPv4, DHCPv6-PD, and delegated NPTv6 " +
			"references inside OpenFlow indirect group buckets while preserving active forwarding",
		networkJSON: ovsGroupIndirectRejectDHCPNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       dhcpLeasePrefixChangePorts(),
		streams: dualStackSpec{
			namePrefix:    "indirect-reject-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portRejectIndirectProbeV4,
			portISPV4:     portRejectIndirectISPV4,
			portProbeV6:   portRejectIndirectProbeV6,
			portISPV6:     portRejectIndirectISPV6,
			portProbeV6In: portRejectIndirectProbeV6In,
			portISPV6In:   portRejectIndirectISPV6In,
		},
		action: verifyIndirectRejectDHCPAction,
	})
	testCase.ActionBeforeTraffic = false
	testCase.WatchAfterAction = false
	testCase.DHCPv4Server = &runner.DHCPv4ServerSpec{
		Namespace:     ispNamespace,
		Link:          linkISPNIC,
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.10"),
		PrefixLen:     leaseChangeDHCPv4Prefix,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: leaseChangeDHCPv4Duration,
		InitialDelay:  0,
	}
	testCase.DHCPv6Server = &runner.DHCPv6ServerSpec{
		Namespace:         ispNamespace,
		Link:              linkISPNIC,
		ServerDUID:        dhcpv6ISPServerDUID(),
		DelegatedPrefix:   netip.MustParsePrefix("2001:db8:10::/48"),
		T1:                leaseChangeDHCPv6T1,
		T2:                leaseChangeDHCPv6T2,
		PreferredLifetime: leaseChangeDHCPv6PrefLT,
		ValidLifetime:     leaseChangeDHCPv6ValidLT,
	}

	return testCase
}

func buildInvalidIndirectDHCPVariants(base []byte) ([]invalidIndirectVariant, error) {
	baseText := string(base)

	const (
		group1ActionOld = `{ "id": 1, "resubmit": { "table": 21 } }`
		group2ActionOld = `{ "id": 1, "resubmit": { "table": 22 } }`
		group2BucketOld = "\"id\": 1,\n                \"action\": [\n                  " +
			group2ActionOld
	)

	if !strings.Contains(baseText, group1ActionOld) ||
		!strings.Contains(baseText, group2BucketOld) {
		return nil, errIndirectDHCPVariantBuild
	}

	dhcpv4JSON := strings.Replace(
		baseText,
		group1ActionOld,
		`{ "id": 1, "set-field": { "ipv4-src": "${dhcpv4:isp}" } }, `+
			`{ "id": 2, "output": "p0" }`,
		1,
	)
	dhcpv6JSON := strings.Replace(
		baseText,
		group2ActionOld,
		`{ "id": 1, "set-field": { "ipv6-src": "${dhcpv6-pd:isp}" } }, `+
			`{ "id": 2, "output": "p0" }`,
		1,
	)
	delegatedConnJSON := strings.Replace(
		baseText,
		group2BucketOld,
		"\"id\": 1,\n                \"connection\": \"isp\",\n                "+
			"\"action\": [\n                  { \"id\": 1, \"output\": \"p0\" }",
		1,
	)

	return []invalidIndirectVariant{
		{name: "indirect-dhcpv4-action", payload: []byte(dhcpv4JSON)},
		{name: "indirect-dhcpv6-pd-action", payload: []byte(dhcpv6JSON)},
		{name: "indirect-delegated-nptv6-connection", payload: []byte(delegatedConnJSON)},
	}, nil
}

func verifyIndirectRejectDHCPAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidIndirectDHCPVariants(ovsGroupIndirectRejectDHCPNetworkJSON)
	if err != nil {
		slog.Error("build invalid indirect DHCP variants failed", "err", err)

		return err
	}

	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error("read baseline LoadedNetworkHash failed", "err", err)

		return fmt.Errorf("read baseline LoadedNetworkHash: %w", err)
	}

	if err := checkRejectIndirectGroupsPresent(ctx, gatewayClient); err != nil {
		return err
	}

	needRestore := false
	defer func() {
		if !needRestore {
			return
		}

		restoreCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			rejectIndirectRestoreWait,
		)
		defer cancel()

		restoreCfg := &runner.GatewayConfig{
			NetworkJSON: ovsGroupIndirectRejectDHCPNetworkJSON,
			ConfigTOML:  nil,
		}
		if restoreErr := gatewayClient.ReloadDaemon(restoreCtx, restoreCfg); restoreErr != nil {
			slog.Error("restore valid network.json after rejection test failed", "err", restoreErr)
		}
	}()

	for _, variant := range variants {
		needRestore = true
		if err := verifyOneIndirectRejection(ctx, gatewayClient, variant, beforeHash); err != nil {
			return err
		}
	}

	restoreCfg := &runner.GatewayConfig{
		NetworkJSON: ovsGroupIndirectRejectDHCPNetworkJSON,
		ConfigTOML:  nil,
	}
	if err := gatewayClient.ReloadDaemon(ctx, restoreCfg); err != nil {
		slog.Error("restore valid network.json via SIGHUP failed", "err", err)

		return fmt.Errorf("restore valid network.json via SIGHUP: %w", err)
	}

	needRestore = false

	slog.Info(
		"verified mwan-daemon rejected all indirect-group DHCP configs without disrupting traffic",
		"variants_rejected",
		len(variants),
	)

	return nil
}

func verifyOneIndirectRejection(
	ctx context.Context,
	gatewayClient runner.Gateway,
	variant invalidIndirectVariant,
	beforeHash string,
) error {
	out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload)
	if checkErr == nil {
		slog.Error(
			"mwan-daemon check-network accepted invalid indirect DHCP config",
			"variant",
			variant.name,
			"output",
			out,
			"err",
			errIndirectDHCPCheckAccepted,
		)

		return fmt.Errorf("%w: %s", errIndirectDHCPCheckAccepted, variant.name)
	}

	combined := out + "\n" + checkErr.Error()
	if !strings.Contains(combined, rejectIndirectMsgFragment) {
		slog.Error(
			"check-network error missing indirect-bucket rejection message",
			"variant",
			variant.name,
			"err",
			checkErr,
		)

		return fmt.Errorf("%w (%s): %w", errIndirectDHCPWrongReason, variant.name, checkErr)
	}

	reloadCfg := &runner.GatewayConfig{
		NetworkJSON: variant.payload,
		ConfigTOML:  nil,
	}
	_ = gatewayClient.ReloadDaemon(ctx, reloadCfg)

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		slog.Error(
			"read post-rejection LoadedNetworkHash failed",
			"variant",
			variant.name,
			"err",
			err,
		)

		return fmt.Errorf("read LoadedNetworkHash after %s: %w", variant.name, err)
	}

	if afterHash != beforeHash {
		slog.Error(
			"mwan-daemon loaded invalid indirect DHCP config on SIGHUP",
			"variant",
			variant.name,
			"before_hash",
			beforeHash,
			"after_hash",
			afterHash,
			"err",
			errIndirectDHCPReloadAccepted,
		)

		return fmt.Errorf(
			"%w (%s): before=%s after=%s",
			errIndirectDHCPReloadAccepted,
			variant.name,
			beforeHash,
			afterHash,
		)
	}

	if err := checkRejectIndirectGroupsPresent(ctx, gatewayClient); err != nil {
		return fmt.Errorf("%w (%s): %w", errIndirectDHCPGroupsAltered, variant.name, err)
	}

	slog.Info(
		"verified check-network and SIGHUP rejected invalid indirect DHCP variant",
		"variant",
		variant.name,
	)

	return nil
}

func checkRejectIndirectGroupsPresent(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	groups, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups on br-mwan failed", "err", err)

		return fmt.Errorf("dump OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	lines := strings.Split(groups, "\n")

	for _, token := range []string{groupIndirectGroup1Token, groupIndirectGroup2Token} {
		matched := ""

		for _, line := range lines {
			if strings.Contains(line, token) {
				matched = line

				break
			}
		}

		if matched == "" {
			return fmt.Errorf("%w: %s", errGroupIndirectMissing, token)
		}

		if strings.Count(matched, "bucket=") != 1 || strings.Contains(matched, "actions=drop") {
			return fmt.Errorf("%w: %s", errIndirectDHCPGroupsAltered, matched)
		}
	}

	return nil
}
