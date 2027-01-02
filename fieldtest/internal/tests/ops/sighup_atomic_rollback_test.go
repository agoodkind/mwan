package ops

// Unit tests for sighup-atomic-rollback-health-bgp
// verify rejected health and BGP reload variant
// builders and flow-line counting.
//
// Example:
//
//	buildRejectedSIGHUPVariants emits two valid
//	JSON documents for invalid health and BGP.

import (
	"encoding/json"
	"testing"
)

func TestBuildRejectedSIGHUPVariants(t *testing.T) {
	t.Parallel()

	variants, err := buildRejectedSIGHUPVariants(baseNetworkJSON)
	if err != nil {
		t.Fatalf("buildRejectedSIGHUPVariants() err = %v", err)
	}

	const wantCount = 2
	if len(variants) != wantCount {
		t.Fatalf("len(variants) = %d, want %d", len(variants), wantCount)
	}

	for _, variant := range variants {
		if !json.Valid(variant.payload) {
			t.Fatalf("variant %q invalid JSON", variant.name)
		}
	}
}

func TestCountFlowLines(t *testing.T) {
	t.Parallel()

	dump := "OFPST_FLOW reply:\n cookie=0x1, table=0, actions=NORMAL\n cookie=0x2, table=21\n"
	if got := countFlowLines(dump); got != 2 {
		t.Fatalf("countFlowLines() = %d, want 2", got)
	}
}
