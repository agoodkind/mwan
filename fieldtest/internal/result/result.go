// Package result defines structured verdicts,
// measurement states, and check records returned by
// mwan-fieldtest runs.
//
// Example:
//
//	When a port counter stops responding during a
//	restart test, the run records State
//	"not_measured" and Verdict "fail", which makes
//	ExitCode return 1.
package result

import (
	"time"

	"goodkind.io/mwan/fieldtest/internal/version"
)

// State reports whether a run or check collected
// every sample required to evaluate its verdict.
type State string

const (
	// StateMeasured means every required counter
	// and watcher sample arrived and was valid.
	StateMeasured State = "measured"
	// StateNotMeasured means required data was
	// missing, empty, or stale.
	StateNotMeasured State = "not_measured"
	// StateNotApplicable means the gateway lacks a
	// capability declared in Test.Requires.
	StateNotApplicable State = "not_applicable"
)

// Verdict reports the outcome of a test run or
// an individual check.
type Verdict string

const (
	// VerdictPass means all checks measured and
	// met their contract.
	VerdictPass Verdict = "pass"
	// VerdictFail means a check failed or required
	// data was not measured.
	VerdictFail Verdict = "fail"
	// VerdictNotApplicable means the test could not
	// run because the gateway lacks a capability.
	VerdictNotApplicable Verdict = "not_applicable"
	// VerdictNotAllowed means a risky test ran
	// without matching --allow authorization.
	VerdictNotAllowed Verdict = "not_allowed"
)

// Check stores one check's measurement state,
// verdict, and plain-English detail.
type Check struct {
	Name    string  `json:"name"`
	State   State   `json:"state"`
	Verdict Verdict `json:"verdict"`
	Detail  string  `json:"detail"`
}

// Settings stores the operator flags active for
// one run.
type Settings struct {
	ConfigPath string        `json:"config_path,omitempty"`
	MTU        int           `json:"mtu,omitempty"`
	Duration   time.Duration `json:"duration,omitempty"`
	Allow      []string      `json:"allow,omitempty"`
}

// Run records one execution of a fieldtest test,
// including metadata, settings, checks, and timing.
type Run struct {
	Group    string           `json:"group"`
	ID       string           `json:"id"`
	Fault    string           `json:"fault,omitempty"`
	State    State            `json:"state"`
	Verdict  Verdict          `json:"verdict"`
	Detail   string           `json:"detail,omitempty"`
	Error    string           `json:"error,omitempty"`
	Checks   []Check          `json:"checks,omitempty"`
	Settings Settings         `json:"settings"`
	Build    version.Metadata `json:"build"`
	Started  time.Time        `json:"started"`
	Finished time.Time        `json:"finished"`
}

// Passed reports whether the run measured all
// data and exited with VerdictPass.
//
// Callstack: cli > [result]
//
// Called by:
//
//	ExitCode (result.go)
//
// What it does:
//  1. Checks that State is StateMeasured and
//     Verdict is VerdictPass.
//  2. Treats StateNotApplicable and
//     VerdictNotApplicable as false so skipped
//     tests never count as pass.
//
// Example:
//
//	A clean restart run with zero lost packets
//	and intact routes returns true.
func (run Run) Passed() bool {
	return run.State == StateMeasured && run.Verdict == VerdictPass
}

// ProveReport groups every fault-injection run
// performed by the prove command for one test.
type ProveReport struct {
	Group  string `json:"group"`
	ID     string `json:"id"`
	Passed bool   `json:"passed"`
	Runs   []Run  `json:"runs"`
}

// ExitCode maps a slice of runs to a process
// exit status code.
//
// Callstack: cli > [result]
//
// Called by:
//
//	newRunCommand (commands.go)
//
// Calls:
//   - Run.Passed (result.go)
//
// What it does:
//  1. Returns 1 when no tests executed, because
//     executing zero tests never counts as pass.
//  2. Returns 1 if any run did not pass.
//  3. Returns 0 when every run passed.
//
// Example:
//
//	Running a test group that matches zero tests
//	returns exit code 1.
func ExitCode(runs []Run) int {
	if len(runs) == 0 {
		return 1
	}

	for _, run := range runs {
		if !run.Passed() {
			return 1
		}
	}

	return 0
}
