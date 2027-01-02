package ops

// Unit tests for
// yang-deviation-not-supported-rejection verify
// all seven deviated IETF leaf variants produce
// valid JSON payloads.
//
// Example:
//
//	buildYANGDeviationVariants returns seven valid
//	JSON variants covering every deviation block
//	in goodkind-mwan-steering.yang.

import (
	"encoding/json"
	"testing"
)

func TestBuildYANGDeviationVariants(t *testing.T) {
	t.Parallel()

	variants, err := buildYANGDeviationVariants(baseNetworkJSON)
	if err != nil {
		t.Fatalf("buildYANGDeviationVariants() err = %v", err)
	}

	const wantCount = 7
	if len(variants) != wantCount {
		t.Fatalf("len(variants) = %d, want %d", len(variants), wantCount)
	}

	for _, variant := range variants {
		if !json.Valid(variant.payload) {
			t.Fatalf("variant %q produced invalid JSON", variant.name)
		}
	}
}
