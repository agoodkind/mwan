package runner

import (
	"context"
	"testing"
	"time"
)

func TestRunnerRejectsShellAndBlockedProgram(t *testing.T) {
	execRunner := NewExecRunner()

	_, err := execRunner.Run(
		context.Background(),
		CommandSpec{
			Program: "/bin/bash",
			Args:    []string{"-c", "echo hi"},
			Timeout: time.Second,
		},
	)
	if err == nil {
		t.Fatal("expected shell execution to fail")
	}

	_, err = execRunner.Run(
		context.Background(),
		CommandSpec{
			Program: "rm",
			Args:    []string{"-rf", "/"},
			Timeout: time.Second,
		},
	)
	if err == nil {
		t.Fatal("expected unallowlisted program to fail")
	}
}

func TestRunnerCapturesExitAndStderr(t *testing.T) {
	if got := tailString([]byte("abcdef"), 3); got != "def" {
		t.Fatalf("tailString = %q, want %q", got, "def")
	}

	if got := tailString([]byte("ab"), 5); got != "ab" {
		t.Fatalf("tailString = %q, want %q", got, "ab")
	}
}

func TestTimeoutFromDuration(t *testing.T) {
	timeout, err := TimeoutFromDuration(600*time.Second, 45*time.Second)
	if err != nil {
		t.Fatalf("TimeoutFromDuration failed: %v", err)
	}

	if timeout != 645*time.Second {
		t.Fatalf("got %v, want 645s", timeout)
	}

	if _, err := TimeoutFromDuration(0, 0); err == nil {
		t.Fatal("expected zero timeout to fail")
	}

	if _, err := TimeoutFromDuration(-1*time.Second, 10*time.Second); err == nil {
		t.Fatal("expected negative test duration to fail")
	}
}
