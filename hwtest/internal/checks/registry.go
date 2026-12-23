// Package checks maps every row in the mwan-bf2-poc/WORKLOG.md
// "Test harness checks" table to its enforcement kind, owning package, and
// verifying Go test name.
//
// Example:
//
//	A unit test calls ValidateRegistry and fails if any of the 24 rows
//	lacks a check identifier, owner package, or test name.
package checks

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// ExpectedWorklogRowCount is the number of rows in the mwan-bf2-poc
// WORKLOG.md "Test harness checks" table.
const ExpectedWorklogRowCount = 24

const (
	ownerResult    = "internal/result"
	ownerSpec      = "internal/spec"
	ownerRunner    = "internal/runner"
	ownerJournal   = "internal/journal"
	ownerCounters  = "internal/counters"
	ownerLedger    = "internal/ledger"
	ownerTraffic   = "internal/traffic"
	ownerLifecycle = "internal/scenarios/lifecycle"
	ownerDataplane = "internal/scenarios/dataplane"
)

// Kind describes where a harness check is enforced.
type Kind string

const (
	// KindPreflight marks a check run before traffic or remote changes start.
	KindPreflight Kind = "preflight"
	// KindMeasurement marks a check enforced while reading or storing data.
	KindMeasurement Kind = "measurement"
	// KindPassRule marks a check evaluated when scoring a step result.
	KindPassRule Kind = "pass_rule"
)

var (
	errCheckCountMismatch = errors.New("worklog check count mismatch")
	errMissingCheckField  = errors.New("worklog check entry is missing a required field")
	errDuplicateCheckID   = errors.New("duplicate worklog check ID")
)

// HarnessCheck links one WORKLOG.md table row to its code owner and test.
type HarnessCheck struct {
	ID         string
	WorklogRow string
	Kind       Kind
	Owner      string
	TestName   string
}

var allChecks = []HarnessCheck{
	{
		ID:         "WH-01",
		WorklogRow: "Unique run label and start/end times in every evidence file",
		Kind:       KindMeasurement,
		Owner:      ownerResult,
		TestName:   "TestCanReuseCachedStep",
	},
	{
		ID:         "WH-02",
		WorklogRow: "Plain-bridge sender ceiling first and label each step with its limiter",
		Kind:       KindPassRule,
		Owner:      ownerDataplane,
		TestName:   "TestPlainBridgeCeilingControl",
	},
	{
		ID:         "WH-03",
		WorklogRow: "Count offered load on the wire (nic0 sent packets), not in sender program",
		Kind:       KindMeasurement,
		Owner:      ownerLedger,
		TestName:   "TestLedgerBalancesExactLoss",
	},
	{
		ID:         "WH-04",
		WorklogRow: "Pace senders with fq and record sender qdisc and burst size",
		Kind:       KindMeasurement,
		Owner:      ownerCounters,
		TestName:   "TestParseQdiscAndBurst",
	},
	{
		ID:         "WH-05",
		WorklogRow: "Run every speed step for at least 600 seconds for full delivery",
		Kind:       KindPreflight,
		Owner:      ownerSpec,
		TestName:   "TestPlanRejectsShortFullDelivery",
	},
	{
		ID:         "WH-06",
		WorklogRow: "Read poweredge NIC drops, tc qdisc drops, pause frames, and per-core CPU",
		Kind:       KindMeasurement,
		Owner:      ownerCounters,
		TestName:   "TestParseQdiscAndBurst",
	},
	{
		ID:         "WH-07",
		WorklogRow: "Read every hop over same window, p1/p0 together, subtract card control frames",
		Kind:       KindMeasurement,
		Owner:      ownerLedger,
		TestName:   "TestLedgerSubtractsControlFrames",
	},
	{
		ID:         "WH-08",
		WorklogRow: "Count replies and completed connections; verify payload and source address",
		Kind:       KindPassRule,
		Owner:      ownerTraffic,
		TestName:   "TestProbeRejectsWrongSourceAddress",
	},
	{
		ID:         "WH-09",
		WorklogRow: "Continuous sequenced ping across changes and keep zero-rate seconds",
		Kind:       KindMeasurement,
		Owner:      ownerTraffic,
		TestName:   "TestSeriesKeepsZeroRateSeconds",
	},
	{
		ID:         "WH-10",
		WorklogRow: "1s card sampler from before traffic, check sample gaps and empty files",
		Kind:       KindPassRule,
		Owner:      ownerCounters,
		TestName:   "TestDetectSamplerGapAndEmptyDPDK",
	},
	{
		ID:         "WH-11",
		WorklogRow: "Preflight every command, known-good/bad controls, separate per-port counters",
		Kind:       KindPreflight,
		Owner:      ownerLedger,
		TestName:   "TestRejectChipWideDoubleCount",
	},
	{
		ID:         "WH-12",
		WorklogRow: "Check exit status of every helper, save stderr tail, start captures first",
		Kind:       KindMeasurement,
		Owner:      ownerRunner,
		TestName:   "TestRunnerCapturesExitAndStderr",
	},
	{
		ID:         "WH-13",
		WorklogRow: "Set remote timeout from test duration and verify OVS bridges/ports after reset",
		Kind:       KindPreflight,
		Owner:      ownerRunner,
		TestName:   "TestTimeoutFromDuration",
	},
	{
		ID:         "WH-14",
		WorklogRow: "Log connection starts/sec and timestamps before/after group and link changes",
		Kind:       KindMeasurement,
		Owner:      ownerLifecycle,
		TestName:   "TestTransitionLogsTimestamps",
	},
	{
		ID:         "WH-15",
		WorklogRow: "Split generator errors by operation and error code; capture data ports",
		Kind:       KindMeasurement,
		Owner:      ownerTraffic,
		TestName:   "TestProbeSplitsErrorsByCode",
	},
	{
		ID:         "WH-16",
		WorklogRow: "Keep VLAN tags in captures and use an independent control path",
		Kind:       KindPreflight,
		Owner:      ownerDataplane,
		TestName:   "TestControlPathIndependence",
	},
	{
		ID:         "WH-17",
		WorklogRow: "Measure the same address family and destination as the change under test",
		Kind:       KindPreflight,
		Owner:      ownerLifecycle,
		TestName:   "TestOutageRequiresMatchingFamily",
	},
	{
		ID:         "WH-18",
		WorklogRow: "Read hit counters for every rule in a chain before and after each flood",
		Kind:       KindMeasurement,
		Owner:      ownerDataplane,
		TestName:   "TestChainRuleHitsRequired",
	},
	{
		ID:         "WH-19",
		WorklogRow: "Derive expected values from the source/RFC vectors, not by hand",
		Kind:       KindPassRule,
		Owner:      ownerDataplane,
		TestName:   "TestExpectedValuesFromVectors",
	},
	{
		ID:         "WH-20",
		WorklogRow: "Save OVS settings, firmware state, capabilities, and full baseline before run",
		Kind:       KindPreflight,
		Owner:      ownerJournal,
		TestName:   "TestBaselineSavedBeforeChange",
	},
	{
		ID:         "WH-21",
		WorklogRow: "Record ISPs used, TCP resets, and bytes delivered per connection",
		Kind:       KindMeasurement,
		Owner:      ownerLifecycle,
		TestName:   "TestConnectionDeliveryRecorded",
	},
	{
		ID:         "WH-22",
		WorklogRow: "Check next-hop MAC addresses against live ARP/neighbor entries after cabling",
		Kind:       KindPreflight,
		Owner:      ownerSpec,
		TestName:   "TestLabRejectsDuplicateMAC",
	},
	{
		ID:         "WH-23",
		WorklogRow: "Confirm endpoints with a direct control before putting a gateway in the path",
		Kind:       KindPassRule,
		Owner:      ownerDataplane,
		TestName:   "TestDirectEndpointControl",
	},
	{
		ID:         "WH-24",
		WorklogRow: "Record per-process CPU of logging services during idle or CPU baseline",
		Kind:       KindMeasurement,
		Owner:      ownerJournal,
		TestName:   "TestBaselineIncludesLoggerCPU",
	},
}

// All returns a copy of all 24 mapped checks from the WORKLOG.md
// "Test harness checks" table in table order.
//
// It copies the package slice so callers cannot mutate the registry at
// runtime.
//
// Example:
//
//	Entry 0 is {"ID":"WH-01","Kind":"measurement",
//	"Owner":"internal/result","TestName":"TestCanReuseCachedStep"}.
func All() []HarnessCheck {
	out := make([]HarnessCheck, len(allChecks))
	copy(out, allChecks)

	return out
}

// ValidateRegistry verifies that every expected WORKLOG.md row is mapped
// with a unique ID, owner package, enforcement kind, and verifying test name.
//
// It returns an error if any row is missing, duplicated, or incomplete.
//
// Example:
//
//	Passing 23 entries returns "worklog check count mismatch: got 23,
//	want 24".
func ValidateRegistry(entries []HarnessCheck) error {
	if len(entries) != ExpectedWorklogRowCount {
		slog.Warn(
			"worklog check count mismatch",
			"got",
			len(entries),
			"want",
			ExpectedWorklogRowCount,
		)

		return fmt.Errorf(
			"%w: got %d, want %d",
			errCheckCountMismatch,
			len(entries),
			ExpectedWorklogRowCount,
		)
	}

	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if strings.TrimSpace(entry.ID) == "" ||
			strings.TrimSpace(entry.WorklogRow) == "" ||
			entry.Kind == "" ||
			strings.TrimSpace(entry.Owner) == "" ||
			strings.TrimSpace(entry.TestName) == "" {
			slog.Warn("worklog check missing required field", "id", entry.ID)

			return fmt.Errorf("%w: %+v", errMissingCheckField, entry)
		}

		if _, dup := seen[entry.ID]; dup {
			slog.Warn("duplicate worklog check ID", "id", entry.ID)

			return fmt.Errorf("%w: %s", errDuplicateCheckID, entry.ID)
		}

		seen[entry.ID] = struct{}{}
	}

	return nil
}
