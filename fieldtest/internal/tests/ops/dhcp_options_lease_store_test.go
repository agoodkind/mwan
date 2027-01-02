package ops

// Unit tests for dhcp-client-options-and-lease-store
// verify embedded config and invalid DHCP option
// variant generation.
//
// Example:
//
//	buildInvalidDHCPOptionsVariants emits valid JSON
//	for relative lease-store and malformed DUID.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDHCPOptionsAndLeaseStoreVariants(t *testing.T) {
	t.Parallel()

	if !json.Valid(dhcpClientOptionsNetworkJSON) {
		t.Fatal("dhcp_client_options_network.json is invalid JSON")
	}

	text := string(dhcpClientOptionsNetworkJSON)

	for _, token := range []string{
		`"goodkind-mwan-steering:lease-store": "/var/lib/mwan/custom-leases"`,
		`"client-id": "mwan-ops-test-client"`,
		`"duid-type": "raw"`,
		`"prefix-iaid": 42`,
		`"without-ra": "solicit"`,
		`"use-dns": false`,
		`"use-routes": true`,
	} {
		if !strings.Contains(text, token) {
			t.Fatalf("dhcp_client_options_network.json missing %s", token)
		}
	}

	variants, err := buildInvalidDHCPOptionsVariants(dhcpClientOptionsNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidDHCPOptionsVariants() err = %v", err)
	}

	const wantCount = 2
	if len(variants) != wantCount {
		t.Fatalf("len(variants) = %d, want %d", len(variants), wantCount)
	}
}
