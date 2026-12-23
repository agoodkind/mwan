// Package dataplane defines controls and pass rules for packet translation,
// direct endpoint checks, plain-bridge ceilings, chain rule hits, and alert
// scenarios across MTU 1500 and MTU 1600.
//
// Example:
//
//	CheckDirectEndpointControl compares sent and received packet counts
//	and returns StatusFail whenever they differ instead of hardcoding pass.
package dataplane

import (
	"fmt"
	"math"
	"strings"

	"goodkind.io/mwan/hwtest/internal/result"
)

const (
	checkDirectControl = "direct_endpoint_control"
	checkPlainBridge   = "plain_bridge_ceiling"
	checkControlPath   = "control_path_independence"
	checkChainRuleHits = "chain_rule_hits"
	checkExpectedRatio = "expected_ratio_from_vector"
)

// CheckDirectEndpointControl verifies that a direct host-to-host control
// delivered every sent packet with no missing or extra counts.
//
// It returns StatusFail when sent is not positive or when received does not
// equal sent.
//
// Example:
//
//	sent=1000 and received=998 returns StatusFail.
func CheckDirectEndpointControl(sent int64, received int64) result.CheckResult {
	if sent <= 0 {
		return result.CheckResult{
			Name:     checkDirectControl,
			Status:   result.StatusNotMeasured,
			Required: true,
			Detail:   "direct endpoint control sent zero packets",
		}
	}

	if received != sent {
		return result.CheckResult{
			Name:     checkDirectControl,
			Status:   result.StatusFail,
			Required: true,
			Detail:   fmt.Sprintf("direct control mismatch (sent=%d received=%d)", sent, received),
		}
	}

	return result.CheckResult{
		Name:     checkDirectControl,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "direct endpoint control matched sent and received counts",
	}
}

// CheckPlainBridgeCeiling requires a positive plain-bridge ceiling measurement
// and an explicit limiter label before scored gateway runs begin.
//
// It returns StatusNotMeasured when throughput is not positive and StatusFail
// when limiter is blank.
//
// Example:
//
//	throughputBPS=0 returns StatusNotMeasured so scored runs cannot proceed
//	without a sender ceiling baseline.
func CheckPlainBridgeCeiling(throughputBPS float64, limiter string) result.CheckResult {
	if throughputBPS <= 0 {
		return result.CheckResult{
			Name:     checkPlainBridge,
			Status:   result.StatusNotMeasured,
			Required: true,
			Detail:   "plain-bridge ceiling throughput was not measured",
		}
	}

	if strings.TrimSpace(limiter) == "" {
		return result.CheckResult{
			Name:     checkPlainBridge,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "plain-bridge ceiling step lacks a limiter label",
		}
	}

	return result.CheckResult{
		Name:     checkPlainBridge,
		Status:   result.StatusPass,
		Required: true,
		Detail:   fmt.Sprintf("plain-bridge ceiling recorded (limiter=%s)", limiter),
	}
}

// CheckControlPathIndependence fails when the control path shares the same
// physical port as the datapath change under test.
//
// It compares trimmed port names case-insensitively.
//
// Example:
//
//	controlPort="p0" and testedPort="p0" returns StatusFail.
func CheckControlPathIndependence(controlPort string, testedPort string) result.CheckResult {
	ctrl := strings.TrimSpace(controlPort)
	test := strings.TrimSpace(testedPort)
	if ctrl == "" || test == "" {
		return result.CheckResult{
			Name:     checkControlPath,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "both control and tested port names are required",
		}
	}

	if strings.EqualFold(ctrl, test) {
		return result.CheckResult{
			Name:     checkControlPath,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "control path shares tested port " + test,
		}
	}

	return result.CheckResult{
		Name:     checkControlPath,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "control path uses a separate port",
	}
}

// CheckChainRuleHits verifies that every rule in a chained rule list was read
// before and after a flood and recorded at least one new hit.
//
// It fails if any expected rule is missing from either snapshot or had zero
// delta hits.
//
// Example:
//
//	When rule "r2" stays at 10 hits before and after the flood,
//	CheckChainRuleHits returns StatusFail.
func CheckChainRuleHits(
	before map[string]int64,
	after map[string]int64,
	expectedRules []string,
) result.CheckResult {
	if len(expectedRules) == 0 {
		return result.CheckResult{
			Name:     checkChainRuleHits,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "expected rule list cannot be empty",
		}
	}

	for _, rule := range expectedRules {
		beforeHits, okBefore := before[rule]
		afterHits, okAfter := after[rule]
		if !okBefore || !okAfter {
			return result.CheckResult{
				Name:     checkChainRuleHits,
				Status:   result.StatusNotMeasured,
				Required: true,
				Detail:   fmt.Sprintf("rule %s missing from before or after hit snapshot", rule),
			}
		}

		if afterHits <= beforeHits {
			return result.CheckResult{
				Name:     checkChainRuleHits,
				Status:   result.StatusFail,
				Required: true,
				Detail:   fmt.Sprintf("rule %s recorded zero new hits", rule),
			}
		}
	}

	return result.CheckResult{
		Name:     checkChainRuleHits,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "every expected rule in chain recorded new hits",
	}
}

// CheckExpectedRatio compares an observed share against a ratio derived from
// source integer weights such as OVS bucket slots (for example 11 of 16).
//
// It fails when total or expectedDenominator is not positive or when the
// observed ratio deviates beyond tolerance.
//
// Example:
//
//	For OVS 2:1 weighting (11/16 = 0.6875), observed 110 of 160 passes
//	within tolerance 0.01.
func CheckExpectedRatio(
	observed int64,
	total int64,
	expectedNumerator int64,
	expectedDenominator int64,
	tolerance float64,
) result.CheckResult {
	if total <= 0 || expectedDenominator <= 0 {
		return result.CheckResult{
			Name:     checkExpectedRatio,
			Status:   result.StatusNotMeasured,
			Required: true,
			Detail:   "total and expected denominator must be positive",
		}
	}

	actual := float64(observed) / float64(total)
	want := float64(expectedNumerator) / float64(expectedDenominator)
	if math.Abs(actual-want) > tolerance {
		return result.CheckResult{
			Name:     checkExpectedRatio,
			Status:   result.StatusFail,
			Required: true,
			Detail: fmt.Sprintf(
				"ratio mismatch (got=%.4f want=%.4f tol=%.4f)",
				actual,
				want,
				tolerance,
			),
		}
	}

	return result.CheckResult{
		Name:     checkExpectedRatio,
		Status:   result.StatusPass,
		Required: true,
		Detail:   fmt.Sprintf("ratio matched vector (got=%.4f want=%.4f)", actual, want),
	}
}
