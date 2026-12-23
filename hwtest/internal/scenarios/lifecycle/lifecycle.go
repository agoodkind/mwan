// Package lifecycle defines preconditions and pass rules for startup,
// reload, restart, BFD, and outage scenarios run at MTU 1500 and MTU 1600.
//
// Example:
//
//	CheckMatchingFamily fails if an IPv6 route withdrawal is tested with
//	IPv4 probe traffic.
package lifecycle

import (
	"fmt"
	"strings"
	"time"

	"goodkind.io/mwan/hwtest/internal/result"
)

const (
	checkBFDPrecondition = "bfd_precondition"
	checkMatchingFamily  = "matching_address_family"
	checkBIRDRoutes      = "bird_routes"
	checkTransitionRec   = "transition_record"
)

// TransitionRecord captures timing and per-connection delivery fields across
// one group change, link change, reload, or restart.
type TransitionRecord struct {
	BeforeUTC           time.Time
	AfterUTC            time.Time
	ConnectionStartsSec int
	ISPsUsed            []string
	TCPResets           int
	BytesPerConnection  map[string]int64
}

// ScenarioCase binds one lifecycle scenario name to one MTU value.
type ScenarioCase struct {
	Name string
	MTU  int
}

// ExpandMTUMatrix pairs every scenario name with every configured MTU value.
//
// It returns an empty slice when either input slice is empty.
//
// Example:
//
//	["cold_start"] and [1500, 1600] produce two ScenarioCase entries.
func ExpandMTUMatrix(names []string, mtus []int) []ScenarioCase {
	cases := make([]ScenarioCase, 0, len(names)*len(mtus))
	for _, name := range names {
		for _, mtu := range mtus {
			cases = append(cases, ScenarioCase{Name: name, MTU: mtu})
		}
	}

	return cases
}

// CheckBFDPrecondition requires a BFD session to report "Up" before a frozen
// card or failover event starts.
//
// It returns StatusNotMeasured when state is blank and StatusFail for any
// non-Up value.
//
// Example:
//
//	State "Init" returns StatusFail with detail "BFD state is Init, want Up".
func CheckBFDPrecondition(state string) result.CheckResult {
	trimmed := strings.TrimSpace(state)
	if trimmed == "" {
		return result.CheckResult{
			Name:     checkBFDPrecondition,
			Status:   result.StatusNotMeasured,
			Required: true,
			Detail:   "BFD session state was empty",
		}
	}

	if !strings.EqualFold(trimmed, "Up") {
		return result.CheckResult{
			Name:     checkBFDPrecondition,
			Status:   result.StatusFail,
			Required: true,
			Detail:   fmt.Sprintf("BFD state is %s, want Up", trimmed),
		}
	}

	return result.CheckResult{
		Name:     checkBFDPrecondition,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "BFD session was Up before event",
	}
}

// CheckMatchingFamily verifies that probe traffic uses the same address
// family as the route, lease, prefix, or outage change under test.
//
// It fails when either family is blank or when the two families differ.
//
// Example:
//
//	changeFamily "ipv6" with probeFamily "ipv4" returns StatusFail.
func CheckMatchingFamily(changeFamily string, probeFamily string) result.CheckResult {
	change := strings.ToLower(strings.TrimSpace(changeFamily))
	probe := strings.ToLower(strings.TrimSpace(probeFamily))
	if change == "" || probe == "" {
		return result.CheckResult{
			Name:     checkMatchingFamily,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "both change and probe address families are required",
		}
	}

	if change != probe {
		return result.CheckResult{
			Name:     checkMatchingFamily,
			Status:   result.StatusFail,
			Required: true,
			Detail:   fmt.Sprintf("change family %s does not match probe family %s", change, probe),
		}
	}

	return result.CheckResult{
		Name:     checkMatchingFamily,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "probe address family matches change",
	}
}

// CheckBIRDRoutes rejects backup routes on tested addresses and flags route
// withdrawal events recorded between before and after counters.
//
// It returns StatusFail if hasBackupRoute is true, withdrawalEvents > 0, or
// route counters changed unexpectedly.
//
// Example:
//
//	hasBackupRoute=true returns StatusFail even when zero packets dropped.
func CheckBIRDRoutes(
	beforeCount int,
	afterCount int,
	withdrawalEvents int,
	hasBackupRoute bool,
) result.CheckResult {
	if hasBackupRoute {
		return result.CheckResult{
			Name:     checkBIRDRoutes,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "backup route installed for tested address",
		}
	}

	if withdrawalEvents > 0 || afterCount < beforeCount {
		return result.CheckResult{
			Name:     checkBIRDRoutes,
			Status:   result.StatusFail,
			Required: true,
			Detail: fmt.Sprintf(
				"route withdrawal detected (before=%d after=%d withdrawals=%d)",
				beforeCount,
				afterCount,
				withdrawalEvents,
			),
		}
	}

	return result.CheckResult{
		Name:     checkBIRDRoutes,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "route counters and event stream stayed intact",
	}
}

// CheckTransitionRecorded verifies that timestamps, connection start rates,
// ISPs used, and per-connection byte delivery were captured across a change.
//
// It fails when timestamps are missing or inverted, when connection starts
// are zero, or when ISP/byte maps are empty.
//
// Example:
//
//	ConnectionStartsSec=0 returns StatusFail so a quiet transition cannot
//	claim lossless failover.
func CheckTransitionRecorded(record TransitionRecord) result.CheckResult {
	if record.BeforeUTC.IsZero() || record.AfterUTC.IsZero() ||
		record.AfterUTC.Before(record.BeforeUTC) {
		return result.CheckResult{
			Name:     checkTransitionRec,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "valid before and after timestamps are required",
		}
	}

	if record.ConnectionStartsSec <= 0 {
		return result.CheckResult{
			Name:     checkTransitionRec,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "zero connection starts occurred during transition window",
		}
	}

	if len(record.ISPsUsed) == 0 || len(record.BytesPerConnection) == 0 {
		return result.CheckResult{
			Name:     checkTransitionRec,
			Status:   result.StatusFail,
			Required: true,
			Detail:   "ISPs used and bytes per connection must be recorded",
		}
	}

	return result.CheckResult{
		Name:     checkTransitionRec,
		Status:   result.StatusPass,
		Required: true,
		Detail:   "transition timestamps and per-connection delivery recorded",
	}
}
