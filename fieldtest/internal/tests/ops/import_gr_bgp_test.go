package ops

// Unit tests for wan-bgp-import-and-gr-time verify
// reload and out-of-range variant builders.
//
// Example:
//
//	buildInvalidWANBGPImportGRVariants emits valid
//	JSON documents for GR time 0, 4096, and length 129.

import (
	"encoding/json"
	"testing"
)

func TestWANBGPImportGRVariants(t *testing.T) {
	t.Parallel()

	if !json.Valid(wanBGPImportGRNetworkJSON) {
		t.Fatal("wan_bgp_import_gr_network.json is invalid JSON")
	}

	reloaded, err := buildWANBGPImportGRReloadJSON(wanBGPImportGRNetworkJSON)
	if err != nil {
		t.Fatalf("buildWANBGPImportGRReloadJSON() err = %v", err)
	}

	if !json.Valid(reloaded) {
		t.Fatal("reloaded WAN BGP import/GR JSON invalid")
	}

	variants, err := buildInvalidWANBGPImportGRVariants(wanBGPImportGRNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidWANBGPImportGRVariants() err = %v", err)
	}

	const wantInvalid = 3
	if len(variants) != wantInvalid {
		t.Fatalf("len(variants) = %d, want %d", len(variants), wantInvalid)
	}
}
