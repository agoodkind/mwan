package ops

// Unit tests for wan-bgp-non179-peer-port verify
// embedded config and peer-port replacement.
//
// Example:
//
//	replaceWANBGPPeerPort updates peer-port 1179 to
//	2179 and produces valid JSON.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReplaceWANBGPPeerPort(t *testing.T) {
	t.Parallel()

	if !json.Valid(wanBGPNon179NetworkJSON) {
		t.Fatal("wan_bgp_non179_network.json is invalid JSON")
	}

	updated, err := replaceWANBGPPeerPort(wanBGPNon179NetworkJSON, 2179)
	if err != nil {
		t.Fatalf("replaceWANBGPPeerPort(2179) err = %v", err)
	}

	if !strings.Contains(string(updated), `"peer-port": 2179`) {
		t.Fatal("updated JSON missing peer-port 2179")
	}
}
