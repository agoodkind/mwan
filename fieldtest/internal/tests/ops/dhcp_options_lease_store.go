package ops

// DHCP client options and lease-store scenario
// (MWAN-870) verifies client-id, duid-type, duid,
// iaid, without-ra, use-dns, use-routes, and
// custom lease-store paths on a live DHCPv4 and
// DHCPv6-PD gateway.
//
// Example:
//
//	Running dhcp-client-options-and-lease-store
//	acquires leases using custom client-id, raw
//	DUID, prefix-iaid 42, without-ra solicit, and
//	lease-store /var/lib/mwan/custom-leases.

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

//go:embed configs/dhcp_client_options_network.json
var dhcpClientOptionsNetworkJSON []byte

const (
	dhcpClientOptionsID        = "dhcp-client-options-and-lease-store"
	dhcpOptionsV4PrefixLen     = 24
	dhcpOptionsV4LeaseDuration = 60 * time.Second
	dhcpOptionsV6T1            = 30 * time.Second
	dhcpOptionsV6T2            = 45 * time.Second
	dhcpOptionsV6PrefLT        = 90 * time.Second
	dhcpOptionsV6ValidLT       = 120 * time.Second
)

var (
	errDHCPOptionsTemplateBuild = errors.New(
		"failed to build DHCP client options variant from embedded template",
	)
	errDHCPOptionsInvalidAccepted = errors.New(
		"mwan-daemon check-network accepted invalid DHCP option or relative lease-store path",
	)
)

// DHCPClientOptionsAndLeaseStore returns the
// dhcp-client-options-and-lease-store scenario
// definition (MWAN-870).
//
// Callstack: cli > tests > [dhcp-client-options-and-lease-store]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyDHCPOptionsAndLeaseStoreAction (dhcp_options_lease_store.go)
//
// What it does:
//  1. Starts DHCPv4 (203.0.113.10/24) and
//     DHCPv6-PD (2001:db8:10::/48) responders and
//     installs network.json with client-id,
//     duid-type/duid, prefix-iaid, without-ra,
//     use-dns, use-routes, and custom lease-store.
//  2. Waits for both DHCPv4 and DHCPv6-PD leases
//     to bind on the gateway.
//  3. Verifies check-network rejects relative
//     lease-store paths and malformed DUID strings.
//
// Example:
//
//	The returned Test has ID
//	"dhcp-client-options-and-lease-store" and runs
//	at MTU 1500.
func DHCPClientOptionsAndLeaseStore() runner.Test {
	testCase := newControlPlaneTest(controlPlaneTestSpec{
		id: dhcpClientOptionsID,
		summary: "Verify DHCP client-id, duid-type/duid, iaid, without-ra, " +
			"use-dns, use-routes, and custom lease-store paths",
		networkJSON:   dhcpClientOptionsNetworkJSON,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyDHCPOptionsAndLeaseStoreAction,
		actionCleanup: nil,
	})
	testCase.DHCPv4Server = &runner.DHCPv4ServerSpec{
		Namespace:     ispNamespace,
		Link:          linkISPNIC,
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.10"),
		PrefixLen:     dhcpOptionsV4PrefixLen,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: dhcpOptionsV4LeaseDuration,
		InitialDelay:  0,
	}
	testCase.DHCPv6Server = &runner.DHCPv6ServerSpec{
		Namespace:         ispNamespace,
		Link:              linkISPNIC,
		ServerDUID:        []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x99},
		DelegatedPrefix:   netip.MustParsePrefix("2001:db8:10::/48"),
		T1:                dhcpOptionsV6T1,
		T2:                dhcpOptionsV6T2,
		PreferredLifetime: dhcpOptionsV6PrefLT,
		ValidLifetime:     dhcpOptionsV6ValidLT,
	}

	return testCase
}

func buildInvalidDHCPOptionsVariants(base []byte) ([]invalidConfigVariant, error) {
	text := string(base)

	relativeLeaseStore := strings.Replace(
		text,
		`"/var/lib/mwan/custom-leases"`,
		`"relative/leases"`,
		1,
	)
	malformedDUID := strings.Replace(text, `"00:03:00:01:00:00:5e:00:53:02"`, `"not-a-duid"`, 1)

	variants := []invalidConfigVariant{
		{name: "relative-lease-store-path", payload: []byte(relativeLeaseStore)},
		{name: "malformed-dhcpv6-duid", payload: []byte(malformedDUID)},
	}

	for _, variant := range variants {
		if string(variant.payload) == text || !json.Valid(variant.payload) {
			slog.Error(
				"failed to build invalid DHCP options variant",
				"variant",
				variant.name,
				"err",
				errDHCPOptionsTemplateBuild,
			)

			return nil, fmt.Errorf("%w (%s)", errDHCPOptionsTemplateBuild, variant.name)
		}
	}

	return variants, nil
}

func verifyDHCPOptionsAndLeaseStoreAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, dhcpClientOptionsNetworkJSON); err != nil {
		return fmt.Errorf("check-network DHCP client options config: %w", err)
	}

	if err := host.WaitDHCPv4ClientIP(ctx, netip.MustParseAddr("203.0.113.10")); err != nil {
		return fmt.Errorf("wait DHCPv4 lease with custom client-id: %w", err)
	}

	if err := host.WaitDHCPv6Prefix(ctx, netip.MustParsePrefix("2001:db8:10::/48")); err != nil {
		return fmt.Errorf("wait DHCPv6-PD lease with custom DUID and IAID: %w", err)
	}

	invalidVariants, err := buildInvalidDHCPOptionsVariants(dhcpClientOptionsNetworkJSON)
	if err != nil {
		return err
	}

	for _, variant := range invalidVariants {
		if out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload); checkErr == nil {
			slog.Error(
				"check-network accepted invalid DHCP option variant",
				"variant",
				variant.name,
				"output",
				out,
				"err",
				errDHCPOptionsInvalidAccepted,
			)

			return fmt.Errorf("%w: %s", errDHCPOptionsInvalidAccepted, variant.name)
		}
	}

	slog.Info("verified DHCP client options and custom lease-store validation")

	return nil
}
