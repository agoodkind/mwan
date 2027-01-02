package ops

// Unit tests for wan-health-http-hysteresis-disabled
// verify embedded config and health variant
// builders.
//
// Example:
//
//	buildHealthDisabledJSON toggles health/enabled
//	to false while preserving valid JSON.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWANHealthHTTPHysteresisVariants(t *testing.T) {
	t.Parallel()

	if !json.Valid(wanHealthHTTPHysteresisNetworkJSON) {
		t.Fatal("wan_health_http_hysteresis_network.json is invalid JSON")
	}

	disabled, err := buildHealthDisabledJSON(wanHealthHTTPHysteresisNetworkJSON)
	if err != nil {
		t.Fatalf("buildHealthDisabledJSON() err = %v", err)
	}

	if !strings.Contains(string(disabled), `"enabled": false`) {
		t.Fatal("disabled variant missing enabled: false")
	}

	invalid, err := buildInvalidHealthThresholdJSON(wanHealthHTTPHysteresisNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidHealthThresholdJSON() err = %v", err)
	}

	if !strings.Contains(string(invalid), `"success-threshold": 5`) {
		t.Fatal("invalid threshold variant missing success-threshold: 5")
	}
}
