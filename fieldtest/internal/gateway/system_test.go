package gateway

// Unit tests for gateway system operations exercise ordering-cycle detection
// and SSH configuration validation for binary swap, rollback, cleanup, reboot,
// boot ID lookup, and systemd verification.
//
// Example:
//
//	Running go test ./internal/gateway verifies findOrderingCycleLines flags
//	"Ordering cycle found" lines while accepting clean boot journals.

import (
	"errors"
	"log/slog"
	"testing"
)

func TestFindOrderingCycleLines(t *testing.T) {
	t.Parallel()

	clean := "systemd[1]: Started mwan-daemon.service.\nsystemd[1]: Reached target multi-user.target.\n"
	if got := findOrderingCycleLines(clean); len(got) != 0 {
		t.Fatalf("findOrderingCycleLines(clean) = %v, want empty", got)
	}

	withCycle := "" +
		"systemd[1]: network-online.target: Found ordering cycle on mwan-daemon.service/start\n" +
		"systemd[1]: Ordering cycle found, skipping mwan-daemon.service\n"
	got := findOrderingCycleLines(withCycle)
	if len(got) != 1 {
		t.Fatalf("findOrderingCycleLines(withCycle) = %v, want 1 match", got)
	}
}

func TestSystemOperationsRequireSSHConfig(t *testing.T) {
	t.Parallel()

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
	}

	if err := client.SwapDaemonBinary(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("SwapDaemonBinary() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.RollbackDaemonBinary(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("RollbackDaemonBinary() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.CleanupDaemonBinary(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("CleanupDaemonBinary() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.RebootCard(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("RebootCard() error = %v, want %v", err, errSSHHostMissing)
	}

	if _, err := client.BootID(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("BootID() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.CheckSystemdOrderingCycles(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("CheckSystemdOrderingCycles() error = %v, want %v", err, errSSHHostMissing)
	}
}
