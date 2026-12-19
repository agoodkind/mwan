//go:build linux && netns

package ovstest

// Namespace switch tests verify bounded daemon startup and stop waits,
// Pdeathsig supervision, and private tmpfs mount isolation. For example, a
// sentinel file written inside /etc/systemd/network or /var/lib/mwan during
// ovstest.Run disappears outside the child mount namespace.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

	_, err := startDaemonWithLimit(
		t.Context(),
		50*time.Millisecond,
		"sleep",
		cmd,
		ready,
		requestDaemonExit,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("startDaemonWithLimit error = %v, want context.DeadlineExceeded", err)
	}

	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("SysProcAttr = %+v, want Pdeathsig SIGKILL", cmd.SysProcAttr)
	}

	if cmd.Process == nil {
		t.Fatal("command did not start")
	}

	if killErr := unix.Kill(cmd.Process.Pid, 0); !errors.Is(killErr, unix.ESRCH) {
		t.Fatalf("timed-out daemon pid %d still exists: %v", cmd.Process.Pid, killErr)
	}
}

func TestStopDaemonBoundsWaitWhenProcessIgnoresExit(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	noopExit := func(context.Context, string) ([]byte, error) {
		return nil, nil
	}

	stop, err := startDaemonWithLimit(
		t.Context(),
		50*time.Millisecond,
		"sleep",
		cmd,
		func(context.Context) error { return nil },
		noopExit,
	)
	if err != nil {
		t.Fatalf("startDaemonWithLimit returned %v, want nil", err)
	}

	stopErr := stop()
	if !errors.Is(stopErr, context.DeadlineExceeded) {
		t.Fatalf("stop() error = %v, want context.DeadlineExceeded", stopErr)
	}

	if killErr := unix.Kill(cmd.Process.Pid, 0); !errors.Is(killErr, unix.ESRCH) {
		t.Fatalf("stuck daemon pid %d still exists after bounded stop: %v", cmd.Process.Pid, killErr)
	}
}

func TestRunIsolatesPrivateTmpfsMounts(t *testing.T) {
	networkSentinel := filepath.Join("/etc/systemd/network", "ovstest-private.network")
	stateSentinel := filepath.Join("/var/lib/mwan", "ovstest-private.state")

	Run(
		t,
		func(t *testing.T, _ *Switch) {
			mountInfo, err := os.ReadFile("/proc/self/mountinfo")
			if err != nil {
				t.Fatalf("read /proc/self/mountinfo: %v", err)
			}

			for _, mountPoint := range []string{"/etc/systemd/network", "/var/lib/mwan"} {
				if !hasTmpfsMountPoint(string(mountInfo), mountPoint) {
					t.Fatalf(
						"expected private tmpfs mount on %s in mountinfo:\n%s",
						mountPoint,
						mountInfo,
					)
				}
			}

			for _, sentinel := range []string{networkSentinel, stateSentinel} {
				if err := os.WriteFile(sentinel, []byte("isolated"), 0o644); err != nil {
					t.Fatalf("write %s in child tmpfs: %v", sentinel, err)
				}
			}
		},
	)

	if os.Getenv(childEnv) == "1" {
		return
	}

	for _, sentinel := range []string{networkSentinel, stateSentinel} {
		if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("child tmpfs sentinel %s leaked into parent namespace: %v", sentinel, err)
		}
	}
}

func hasTmpfsMountPoint(mountInfo string, target string) bool {
	for line := range strings.SplitSeq(mountInfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 || fields[4] != target {
			continue
		}

		sep := -1
		for index, token := range fields {
			if token == "-" {
				sep = index

				break
			}
		}

		if sep >= 0 && sep+1 < len(fields) && fields[sep+1] == "tmpfs" {
			return true
		}
	}

	return false
}
