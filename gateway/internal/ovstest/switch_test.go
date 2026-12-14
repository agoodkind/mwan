//go:build linux && netns

package ovstest

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStartDaemonWithLimitKillsProcessOnTimeout(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	ready := func(ctx context.Context) error {
		<-ctx.Done()

		return ctx.Err()
	}

	_, err := startDaemonWithLimit(t.Context(), 50*time.Millisecond, "sleep", cmd, ready)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("startDaemonWithLimit error = %v, want context.DeadlineExceeded", err)
	}

	if cmd.Process == nil {
		t.Fatal("command did not start")
	}

	if killErr := unix.Kill(cmd.Process.Pid, 0); !errors.Is(killErr, unix.ESRCH) {
		t.Fatalf("timed-out daemon pid %d still exists: %v", cmd.Process.Pid, killErr)
	}
}
