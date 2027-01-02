package execrunner_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	execrunner "goodkind.io/mwan/packaging/internal/exec"
)

func TestRunnerRunAndStreaming(t *testing.T) {
	t.Parallel()

	runner := execrunner.NewRunner()

	out, err := runner.Run(context.Background(), t.TempDir(), nil, "git", "--version")
	if err != nil {
		t.Fatalf("Run(git --version) failed: %v", err)
	}

	if !strings.Contains(string(out), "git version") {
		t.Fatalf("unexpected git version output: %q", string(out))
	}

	var streamOut bytes.Buffer
	var streamErr bytes.Buffer
	err = runner.RunStreaming(
		context.Background(),
		t.TempDir(),
		nil,
		&streamOut,
		&streamErr,
		"git",
		"--version",
	)
	if err != nil {
		t.Fatalf("RunStreaming(git --version) failed: %v", err)
	}

	if !strings.Contains(streamOut.String(), "git version") {
		t.Fatalf("unexpected streaming output: %q", streamOut.String())
	}
}
