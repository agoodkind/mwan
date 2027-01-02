package ops

// Card host firewall enforcement scenario (MWAN-863)
// verifies that BlueField-2 nftables drops
// unsolicited SSH on data ports, allows management
// access on oob_net0, and restricts VXLAN input to
// authorized peers.
//
// Example:
//
//	Running card-host-firewall-enforcement inspects
//	inet mwan_filter and probes SSH on both LAN and
//	WAN data ports from xr11 namespaces.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	cardHostFirewallID = "card-host-firewall-enforcement"

	mgmtInterfaceName = "oob_net0"
	sshPort           = 22
	vxlanPortToken    = "dport 4789"
)

var (
	errFirewallInspectorUnavailable = errors.New(
		"gateway does not implement runner.FirewallInspector",
	)
	errHostTCPProbeUnavailable = errors.New("host does not implement runner.HostTCPProbe")
	errFirewallPolicyNotDrop   = errors.New(
		"inet mwan_filter input chain does not enforce policy drop",
	)
	errFirewallMissingMgmtSSH = errors.New(
		"inet mwan_filter missing SSH permit on management interface",
	)
	errFirewallDataPortSSHOpen = errors.New(
		"unsolicited SSH connection succeeded on gateway data port",
	)
	errFirewallUnauthorizedVXLANOpen = errors.New(
		"inet mwan_filter permits VXLAN UDP 4789 without source peer restriction",
	)
)

// CardHostFirewallEnforcement returns the
// card-host-firewall-enforcement scenario
// definition (MWAN-863).
//
// Callstack: cli > tests > [card-host-firewall-enforcement]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyCardHostFirewallAction (card_host_firewall.go)
//
// What it does:
//  1. Installs the base BlueField-2 OVS config
//     with management-interface oob_net0.
//  2. Inspects inet mwan_filter for input drop
//     policy, oob_net0 SSH allow rules, and absence
//     of wildcard VXLAN UDP 4789 permits.
//  3. Probes TCP port 22 from probe and isp
//     namespaces against gateway data-port IPs and
//     verifies both connections fail.
//
// Example:
//
//	The returned Test has ID
//	"card-host-firewall-enforcement" and runs at
//	MTU 1500.
func CardHostFirewallEnforcement() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: cardHostFirewallID,
		summary: "Verify BlueField-2 nftables drops unsolicited SSH on data ports, " +
			"allows oob_net0 management access, and drops unauthorized VXLAN peers",
		networkJSON:   nil,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyCardHostFirewallAction,
		actionCleanup: nil,
	})
}

func verifyCardHostFirewallAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	inspector, hasInspector := gatewayClient.(runner.FirewallInspector)
	if !hasInspector {
		return errFirewallInspectorUnavailable
	}

	prober, hasProber := host.(runner.HostTCPProbe)
	if !hasProber {
		return errHostTCPProbeUnavailable
	}

	tableText, err := inspector.DumpFirewallTable(ctx, nftFamilyInet, nftTableMWANFilter)
	if err != nil {
		slog.Error("dump inet mwan_filter failed", "err", err)

		return fmt.Errorf("dump inet mwan_filter: %w", err)
	}

	if err := validateHostFirewallRuleset(tableText); err != nil {
		slog.Error("host firewall ruleset validation failed", "err", err)

		return err
	}

	probes := []struct {
		name   string
		ns     string
		srcIP  netip.Addr
		target netip.AddrPort
	}{
		{
			name:   "lan-data-port-ssh-v4",
			ns:     probeNamespace,
			srcIP:  netip.MustParseAddr("10.0.0.2"),
			target: netip.MustParseAddrPort("10.0.0.1:22"),
		},
		{
			name:   "wan-data-port-ssh-v4",
			ns:     ispNamespace,
			srcIP:  netip.MustParseAddr("203.0.113.1"),
			target: netip.MustParseAddrPort("203.0.113.10:22"),
		},
		{
			name:   "lan-data-port-ssh-v6",
			ns:     probeNamespace,
			srcIP:  netip.MustParseAddr("fd00:10::2"),
			target: netip.MustParseAddrPort("[fd00:10::1]:22"),
		},
	}

	for _, probe := range probes {
		connected, probeErr := prober.ProbeTCPConnect(
			ctx,
			probe.ns,
			probe.srcIP,
			probe.target,
			defaultProbeWait,
		)
		if probeErr != nil {
			return fmt.Errorf("probe %s: %w", probe.name, probeErr)
		}

		if connected {
			slog.Error(
				"unsolicited SSH accepted on data port",
				"probe",
				probe.name,
				"target",
				probe.target,
				"err",
				errFirewallDataPortSSHOpen,
			)

			return fmt.Errorf("%w: %s (%s)", errFirewallDataPortSSHOpen, probe.name, probe.target)
		}
	}

	slog.Info("verified card host firewall enforcement on BlueField-2")

	return nil
}

func validateHostFirewallRuleset(tableText string) error {
	if !strings.Contains(tableText, "policy drop") {
		return errFirewallPolicyNotDrop
	}

	hasMgmtSSH := false

	for line := range strings.Lines(tableText) {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, `iifname "`+mgmtInterfaceName+`"`) &&
			strings.Contains(trimmed, fmt.Sprintf("tcp dport %d", sshPort)) &&
			strings.Contains(trimmed, "accept") {
			hasMgmtSSH = true
		}

		if strings.Contains(trimmed, vxlanPortToken) && strings.Contains(trimmed, "accept") {
			hasSourceRestriction := strings.Contains(trimmed, "ip saddr ") ||
				strings.Contains(trimmed, "ip6 saddr ")
			if !hasSourceRestriction {
				slog.Error(
					"unauthorized VXLAN accept rule in firewall",
					"rule",
					trimmed,
					"err",
					errFirewallUnauthorizedVXLANOpen,
				)

				return fmt.Errorf("%w: %s", errFirewallUnauthorizedVXLANOpen, trimmed)
			}
		}
	}

	if !hasMgmtSSH {
		return errFirewallMissingMgmtSSH
	}

	return nil
}
