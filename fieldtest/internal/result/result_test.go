package result_test

import (
	"testing"

	"goodkind.io/mwan/fieldtest/internal/result"
)

func TestRunPassedAndExitCode(t *testing.T) {
	passing := result.Run{
		Group:   "changes",
		ID:      "clean-restart",
		State:   result.StateMeasured,
		Verdict: result.VerdictPass,
	}
	if !passing.Passed() {
		t.Fatal("expected measured+pass run to pass")
	}

	notApplicable := result.Run{
		Group:   "changes",
		ID:      "clean-restart",
		State:   result.StateNotApplicable,
		Verdict: result.VerdictNotApplicable,
	}
	if notApplicable.Passed() {
		t.Fatal("not_applicable run must not pass")
	}

	notMeasured := result.Run{
		Group:   "changes",
		ID:      "clean-restart",
		State:   result.StateNotMeasured,
		Verdict: result.VerdictFail,
	}
	if notMeasured.Passed() {
		t.Fatal("not_measured run must not pass")
	}

	if code := result.ExitCode(nil); code != 1 {
		t.Fatalf("empty runs ExitCode = %d, want 1", code)
	}

	if code := result.ExitCode([]result.Run{passing}); code != 0 {
		t.Fatalf("all passing ExitCode = %d, want 0", code)
	}

	if code := result.ExitCode([]result.Run{passing, notApplicable}); code != 1 {
		t.Fatalf("mixed passing+not_applicable ExitCode = %d, want 1", code)
	}
}
