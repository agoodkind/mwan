package dataplane

import (
	"testing"

	"goodkind.io/mwan/hwtest/internal/result"
)

func TestDirectEndpointControl(t *testing.T) {
	if got := CheckDirectEndpointControl(0, 0); got.Status != result.StatusNotMeasured {
		t.Fatalf("expected StatusNotMeasured for zero sent packets, got %+v", got)
	}

	if got := CheckDirectEndpointControl(1000, 998); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail for mismatched counts, got %+v", got)
	}

	if got := CheckDirectEndpointControl(1000, 1000); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass for matching counts, got %+v", got)
	}
}

func TestPlainBridgeCeilingControl(t *testing.T) {
	if got := CheckPlainBridgeCeiling(0, "sender"); got.Status != result.StatusNotMeasured {
		t.Fatalf("expected StatusNotMeasured for zero throughput, got %+v", got)
	}

	if got := CheckPlainBridgeCeiling(20e9, ""); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail for blank limiter, got %+v", got)
	}

	if got := CheckPlainBridgeCeiling(20e9, "sender_cpu"); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass for measured ceiling, got %+v", got)
	}
}

func TestControlPathIndependence(t *testing.T) {
	if got := CheckControlPathIndependence("p0", "p0"); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail when control shares tested port, got %+v", got)
	}

	if got := CheckControlPathIndependence("mgmt0", "p0"); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass for separate ports, got %+v", got)
	}
}

func TestChainRuleHitsRequired(t *testing.T) {
	before := map[string]int64{"r1": 10, "r2": 10}
	afterMissing := map[string]int64{"r1": 20}
	if got := CheckChainRuleHits(
		before,
		afterMissing,
		[]string{"r1", "r2"},
	); got.Status != result.StatusNotMeasured {
		t.Fatalf("expected StatusNotMeasured for missing rule, got %+v", got)
	}

	afterStale := map[string]int64{"r1": 20, "r2": 10}
	if got := CheckChainRuleHits(
		before,
		afterStale,
		[]string{"r1", "r2"},
	); got.Status != result.StatusFail {
		t.Fatalf("expected StatusFail for zero new hits on r2, got %+v", got)
	}

	afterGood := map[string]int64{"r1": 20, "r2": 15}
	if got := CheckChainRuleHits(
		before,
		afterGood,
		[]string{"r1", "r2"},
	); got.Status != result.StatusPass {
		t.Fatalf("expected StatusPass when all rules hit, got %+v", got)
	}
}

func TestExpectedValuesFromVectors(t *testing.T) {
	if got := CheckExpectedRatio(110, 160, 11, 16, 0.01); got.Status != result.StatusPass {
		t.Fatalf("expected 11/16 vector check to pass, got %+v", got)
	}

	if got := CheckExpectedRatio(107, 160, 11, 16, 0.01); got.Status != result.StatusFail {
		t.Fatalf("expected hand-rounded 66.67%% ratio to fail against 11/16 vector, got %+v", got)
	}
}
