package harness_test

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/fault"
	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/result"
)

type stubCheck struct {
	name string
	res  result.Check
}

func (s stubCheck) Name() string           { return s.name }
func (s stubCheck) Evaluate() result.Check { return s.res }

func sampleTest() harness.Test {
	return harness.Test{
		Group:    "changes",
		ID:       "clean-restart",
		Summary:  "Restart mwan-daemon.",
		Requires: []lab.Capability{lab.OpenFlowDataplane},
		MTUs:     []int{1500, 1600},
		Catches:  []fault.Fault{fault.DropPackets(5)},
		Run:      func(_ *harness.T) {},
	}
}

func TestValidateAndSelect(t *testing.T) {
	valid := []harness.Test{sampleTest()}
	if err := harness.Validate(valid); err != nil {
		t.Fatalf("Validate valid test: %v", err)
	}

	badMTU := sampleTest()
	badMTU.MTUs = []int{1200}
	if err := harness.Validate([]harness.Test{badMTU}); !errors.Is(err, harness.ErrInvalidMTU) {
		t.Fatalf("expected ErrInvalidMTU, got %v", err)
	}

	noCatches := sampleTest()
	noCatches.Catches = nil
	if err := harness.Validate([]harness.Test{noCatches}); !errors.Is(
		err,
		harness.ErrMissingCatches,
	) {
		t.Fatalf("expected ErrMissingCatches, got %v", err)
	}

	if err := harness.Validate([]harness.Test{sampleTest(), sampleTest()}); !errors.Is(
		err,
		harness.ErrDuplicateID,
	) {
		t.Fatalf("expected ErrDuplicateID, got %v", err)
	}

	matched, err := harness.Select(valid, []string{"changes", "clean-restart"})
	if err != nil || len(matched) != 1 || matched[0].ID != "clean-restart" {
		t.Fatalf("Select exact: matched=%v err=%v", matched, err)
	}

	if _, err := harness.Select(
		valid,
		[]string{"unknown"},
	); !errors.Is(err, harness.ErrNoMatchingTests) {
		t.Fatalf("expected ErrNoMatchingTests, got %v", err)
	}
}

func TestTRuntimeFinalize(t *testing.T) {
	ctx := context.Background()
	cfg := lab.Config{}
	handle := harness.NewT(ctx, cfg, 1500)
	if handle.MTU() != 1500 {
		t.Fatalf("MTU() = %d, want 1500", handle.MTU())
	}

	state, verdict, _, errText := handle.Finalize()
	if state != result.StateNotMeasured || verdict != result.VerdictFail || errText == "" {
		t.Fatalf(
			"zero checks must fail as not_measured: state=%s verdict=%s err=%q",
			state,
			verdict,
			errText,
		)
	}

	handle.Expect(stubCheck{
		name: "no-packet-loss",
		res: result.Check{
			Name:    "no-packet-loss",
			State:   result.StateMeasured,
			Verdict: result.VerdictPass,
			Detail:  "ok",
		},
	})
	state, verdict, checks, errText := handle.Finalize()
	if state != result.StateMeasured || verdict != result.VerdictPass || len(checks) != 1 ||
		errText != "" {
		t.Fatalf(
			"expected measured pass: state=%s verdict=%s checks=%d err=%q",
			state,
			verdict,
			len(checks),
			errText,
		)
	}

	handle.Fail("ssh failed")
	state, verdict, _, errText = handle.Finalize()
	if state != result.StateMeasured || verdict != result.VerdictFail || errText != "ssh failed" {
		t.Fatalf("expected fail after Fail(): state=%s verdict=%s err=%q", state, verdict, errText)
	}
}
