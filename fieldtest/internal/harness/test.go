// Package harness defines the fieldtest Test contract,
// test registry validation and selection, the Executor
// interface, and the runtime T handle.
//
// Example:
//
//	When a test registers with an empty Summary or an
//	unknown capability in Requires, Validate rejects
//	it before any command runs.
package harness

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"goodkind.io/mwan/fieldtest/internal/fault"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/result"
)

const (
	// MinIPv6LinkMTU is the IPv6 minimum link MTU
	// required by RFC 8200 Section 5.
	MinIPv6LinkMTU = 1280
)

var (
	// ErrDuplicateID reports two tests sharing
	// the same Group and ID pair.
	ErrDuplicateID = errors.New("duplicate test id")
	// ErrEmptyGroup reports a test missing Group.
	ErrEmptyGroup = errors.New("empty test group")
	// ErrEmptyID reports a test missing ID.
	ErrEmptyID = errors.New("empty test id")
	// ErrEmptySummary reports a test missing
	// its plain-English Summary.
	ErrEmptySummary = errors.New("empty test summary")
	// ErrMissingCatches reports a test that
	// lists zero faults in Catches.
	ErrMissingCatches = errors.New("missing faults in catches")
	// ErrInvalidMTU reports a link MTU below
	// MinIPv6LinkMTU in Test.MTUs.
	ErrInvalidMTU = errors.New("invalid test mtu")
	// ErrNoMatchingTests reports a selector that
	// matches zero registered tests.
	ErrNoMatchingTests = errors.New("no matching tests")
	// ErrZeroChecks reports that a test completed
	// without recording any check.
	ErrZeroChecks = errors.New("test recorded zero checks")
)

// Check evaluates one invariant and returns a
// structured result.Check record.
type Check interface {
	Name() string
	Evaluate() result.Check
}

// RunOptions carries operator flags parsed from the
// command line for run and prove subcommands.
type RunOptions struct {
	ConfigPath string
	MTU        int
	Duration   time.Duration
	Allow      []string
	JSON       bool
}

// Executor runs tests, proves fault detection, and
// restores load-host state for a validated lab.json.
type Executor interface {
	Run(
		ctx context.Context,
		tests []Test,
		cfg lab.Config,
		opts RunOptions,
	) ([]result.Run, error)
	Prove(
		ctx context.Context,
		test Test,
		cfg lab.Config,
		opts RunOptions,
	) (result.ProveReport, error)
	Restore(ctx context.Context, cfg lab.Config) error
}

// Test stores the identity, documentation, required
// gateway capabilities, supported MTUs, optional risk
// warning, provable faults, and run hook for one
// fieldtest test.
type Test struct {
	Group    string
	ID       string
	Summary  string
	Requires []lab.Capability
	MTUs     []int
	Risk     string
	Catches  []fault.Fault
	Run      func(t *T)
}

// FullName joins Group and ID with a single space for
// display and duplicate detection.
//
// Callstack: cli > [harness]
//
// Called by:
//
//	Validate (test.go)
//	writeDescribe (cli/format.go)
//
// What it does:
//  1. Combines Group and ID into "group id".
//
// Example:
//
//	The clean-restart test in group "changes"
//	returns "changes clean-restart".
func (test Test) FullName() string {
	return test.Group + " " + test.ID
}

// Validate checks every registered test before any
// CLI command executes.
//
// Callstack: start > cli > [harness]
//
// Called by:
//
//	NewRootCommand (cli/cli.go)
//
// Calls:
//   - Test.FullName (test.go)
//   - lab.ParseCapability (lab/capabilities.go)
//
// What it does:
//  1. Rejects empty Group, ID, or Summary.
//  2. Rejects unknown capabilities in Requires and
//     MTUs below MinIPv6LinkMTU.
//  3. Rejects tests with empty Catches because
//     every test must name real faults to prove.
//  4. Rejects duplicate Group and ID pairs.
//
// Example:
//
//	Registering two tests both named "changes
//	clean-restart" returns ErrDuplicateID.
func Validate(tests []Test) error {
	seen := make(map[string]struct{}, len(tests))

	for _, test := range tests {
		if err := validateOne(test, seen); err != nil {
			return err
		}
	}

	return nil
}

func validateOne(test Test, seen map[string]struct{}) error {
	if strings.TrimSpace(test.Group) == "" {
		slog.Error("test has empty group", "id", test.ID, "err", ErrEmptyGroup)

		return fmt.Errorf("%w: id=%q", ErrEmptyGroup, test.ID)
	}

	if strings.TrimSpace(test.ID) == "" {
		slog.Error("test has empty id", "group", test.Group, "err", ErrEmptyID)

		return fmt.Errorf("%w: group=%q", ErrEmptyID, test.Group)
	}

	if strings.TrimSpace(test.Summary) == "" {
		slog.Error("test has empty summary", "test", test.FullName(), "err", ErrEmptySummary)

		return fmt.Errorf("%w: %s", ErrEmptySummary, test.FullName())
	}

	for _, capability := range test.Requires {
		if _, err := lab.ParseCapability(string(capability)); err != nil {
			return fmt.Errorf("test %s requires: %w", test.FullName(), err)
		}
	}

	for _, mtu := range test.MTUs {
		if mtu < MinIPv6LinkMTU {
			return fmt.Errorf(
				"%w: %s has mtu %d (RFC 8200 minimum is %d)",
				ErrInvalidMTU,
				test.FullName(),
				mtu,
				MinIPv6LinkMTU,
			)
		}
	}

	if len(test.Catches) == 0 {
		slog.Error(
			"test is missing faults in catches",
			"test",
			test.FullName(),
			"err",
			ErrMissingCatches,
		)

		return fmt.Errorf("%w: %s", ErrMissingCatches, test.FullName())
	}

	key := test.FullName()
	if _, exists := seen[key]; exists {
		slog.Error("duplicate test id registered", "test", key, "err", ErrDuplicateID)

		return fmt.Errorf("%w: %s", ErrDuplicateID, key)
	}

	seen[key] = struct{}{}

	return nil
}

// Select returns the registered tests matching an
// optional group name and optional test ID.
//
// Callstack: cli > [harness]
//
// Called by:
//
//	newDescribeCommand (cli/commands.go)
//	newRunCommand (cli/commands.go)
//	newProveCommand (cli/commands.go)
//
// What it does:
//  1. Returns all tests when no args are given.
//  2. Filters by Group when one arg is given.
//  3. Filters by Group and ID when two args
//     are given.
//  4. Returns ErrNoMatchingTests when zero
//     tests match.
//
// Example:
//
//	Passing ["changes", "clean-restart"] returns
//	the single clean-restart test.
func Select(tests []Test, args []string) ([]Test, error) {
	if len(args) == 0 {
		if len(tests) == 0 {
			return nil, ErrNoMatchingTests
		}

		copied := make([]Test, len(tests))
		copy(copied, tests)

		return copied, nil
	}

	group := args[0]
	wantID := ""
	if len(args) > 1 {
		wantID = args[1]
	}

	var matched []Test

	for _, test := range tests {
		if test.Group != group {
			continue
		}

		if wantID != "" && test.ID != wantID {
			continue
		}

		matched = append(matched, test)
	}

	if len(matched) == 0 {
		selector := strings.Join(args, " ")
		slog.Error("no tests matched selector", "selector", selector, "err", ErrNoMatchingTests)

		return nil, fmt.Errorf("%w: %s", ErrNoMatchingTests, selector)
	}

	return matched, nil
}

type runtimeHooks interface {
	beginRestartWindow()
	waitGatewayHealthy(ctx context.Context, timeout time.Duration) error
	waitSoak(ctx context.Context) error
	verifyManagementRoute(addrOrHost string) error
}

// T is the runtime handle passed to each test's Run
// function for reading configuration, controlling the
// test lifecycle, and recording checks and failures.
type T struct {
	getCtx func() context.Context
	cfg    lab.Config
	mtu    int
	mu     sync.Mutex
	checks []result.Check
	errs   []string
	hooks  runtimeHooks
}

// NewT constructs a test runtime handle bound to ctx,
// cfg, and mtu.
//
// Callstack: harness > [NewT]
//
// Called by:
//
//	Runner.executeRunBody (executor.go)
//	unit tests (test_test.go)
//
// What it does:
//  1. Stores ctx, cfg, and mtu for the test run.
//
// Example:
//
//	Running a test at MTU 1500 passes a T with
//	MTU() == 1500.
func NewT(ctx context.Context, cfg lab.Config, mtu int) *T {
	return &T{
		getCtx: func() context.Context { return ctx },
		cfg:    cfg,
		mtu:    mtu,
		mu:     sync.Mutex{},
		checks: nil,
		errs:   nil,
		hooks:  nil,
	}
}

// Context returns the test run's cancellation context.
//
// Callstack: test > [harness]
//
// What it does:
//  1. Returns the context derived for this test.
//
// Example:
//
//	A test passes t.Context() to exec.CommandContext.
func (testCtx *T) Context() context.Context {
	if testCtx.getCtx == nil {
		return context.Background()
	}

	return testCtx.getCtx()
}

// Config returns the validated lab.json configuration.
//
// Callstack: test > [harness]
//
// What it does:
//  1. Returns the active lab.Config value.
//
// Example:
//
//	restartMwanOverSSH reads Gateway.ResolvedSSHHost()
//	from t.Config().
func (testCtx *T) Config() lab.Config { return testCtx.cfg }

// MTU returns the active link MTU for this iteration.
//
// Callstack: test > [harness]
//
// What it does:
//  1. Returns the MTU applied for the current run.
//
// Example:
//
//	Returns 1500 on the first pass and 1600 on the
//	second pass.
func (testCtx *T) MTU() int { return testCtx.mtu }

// Expect evaluates chk and records its structured
// result.Check into the run.
//
// Callstack: test > [harness]
//
// What it does:
//  1. Evaluates chk and appends the result under lock.
//
// Example:
//
//	t.Expect(stream.NoPacketLoss(traffic)) appends the
//	"no-packet-loss" check record.
func (testCtx *T) Expect(chk Check) {
	if chk == nil {
		testCtx.Fail("nil check passed to Expect")

		return
	}

	recorded := chk.Evaluate()
	testCtx.mu.Lock()
	defer testCtx.mu.Unlock()

	testCtx.checks = append(testCtx.checks, recorded)
}

// Fail records a direct test failure message.
//
// Callstack: test > [harness]
//
// What it does:
//  1. Appends msg to the failure list.
//
// Example failure message:
//
//	"restart mwan-daemon: exit status 255"
func (testCtx *T) Fail(msg string) {
	testCtx.mu.Lock()
	defer testCtx.mu.Unlock()

	testCtx.errs = append(testCtx.errs, msg)
}

// Finalize computes the final Run State, Verdict,
// Checks, and Error from recorded expectations.
//
// Callstack: harness > [Finalize]
//
// Called by:
//
//	Runner.executeRunBody (executor.go)
//	unit tests (test_test.go)
//
// What it does:
//  1. Fails the run if zero checks were recorded.
//  2. Marks StateNotMeasured and VerdictFail if any
//     check reported StateNotMeasured.
//  3. Marks VerdictFail if any check failed or any
//     Fail error was recorded.
//  4. Marks StateMeasured and VerdictPass only when
//     every check measured and passed.
//
// Example:
//
//	A test with zero Expect calls returns VerdictFail
//	with ErrZeroChecks.
func (testCtx *T) Finalize() (result.State, result.Verdict, []result.Check, string) {
	testCtx.mu.Lock()
	defer testCtx.mu.Unlock()

	checks := make([]result.Check, len(testCtx.checks))
	copy(checks, testCtx.checks)
	errText := strings.Join(testCtx.errs, "; ")

	if len(checks) == 0 {
		if errText == "" {
			errText = ErrZeroChecks.Error()
		}

		return result.StateNotMeasured, result.VerdictFail, checks, errText
	}

	hasNotMeasured := false
	hasFail := len(testCtx.errs) > 0

	for _, chk := range checks {
		if chk.State != result.StateMeasured {
			hasNotMeasured = true
		}

		if chk.Verdict != result.VerdictPass {
			hasFail = true
		}
	}

	if hasNotMeasured {
		return result.StateNotMeasured, result.VerdictFail, checks, errText
	}

	if hasFail {
		return result.StateMeasured, result.VerdictFail, checks, errText
	}

	return result.StateMeasured, result.VerdictPass, checks, ""
}
