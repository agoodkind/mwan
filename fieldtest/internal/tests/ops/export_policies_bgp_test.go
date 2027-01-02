package ops

// Unit tests for wan-bgp-export-policies verify
// embedded OVS and kernel configs and generated
// reload and negative test variants.
//
// Example:
//
//	buildInvalidWANBGPExportVariants produces three
//	valid JSON documents covering backup-for rules.

import (
	"encoding/json"
	"testing"
)

func TestWANBGPExportPolicyVariants(t *testing.T) {
	t.Parallel()

	if !json.Valid(wanBGPExportOVSNetworkJSON) {
		t.Fatal("wan_bgp_export_ovs_network.json is invalid JSON")
	}

	if !json.Valid(wanBGPExportKernelNetworkJSON) {
		t.Fatal("wan_bgp_export_kernel_network.json is invalid JSON")
	}

	reloaded, err := buildWANBGPExportReloadJSON(wanBGPExportOVSNetworkJSON)
	if err != nil {
		t.Fatalf("buildWANBGPExportReloadJSON() err = %v", err)
	}

	if !json.Valid(reloaded) {
		t.Fatal("reloaded WAN BGP export JSON invalid")
	}

	variants, err := buildInvalidWANBGPExportVariants(
		wanBGPExportOVSNetworkJSON,
		wanBGPExportKernelNetworkJSON,
	)
	if err != nil {
		t.Fatalf("buildInvalidWANBGPExportVariants() err = %v", err)
	}

	const wantInvalid = 3
	if len(variants) != wantInvalid {
		t.Fatalf("len(variants) = %d, want %d", len(variants), wantInvalid)
	}
}
