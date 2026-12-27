package ovs

// Unit tests for live-binary-upgrade (MWAN-775) exercise the atomic swap,
// restart, rollback, and deferred cleanup recovery paths using in-memory fakes
// with zero sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies live-binary-upgrade restores
//	the backup binary and restarts mwan-daemon if health recovery fails after
//	the atomic swap.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeBinaryUpgradeGateway struct {
	runner.Gateway
	ops             []string
	swapErr         error
	restartErrAt    int
	waitHealthyAt   int
	rollbackErr     error
	restartCalls    int
	waitHealthyCall int
}

func (g *fakeBinaryUpgradeGateway) SwapDaemonBinary(context.Context) error {
	g.ops = append(g.ops, "swap")

	return g.swapErr
}

func (g *fakeBinaryUpgradeGateway) RollbackDaemonBinary(context.Context) error {
	g.ops = append(g.ops, "rollback")

	return g.rollbackErr
}

func (g *fakeBinaryUpgradeGateway) CleanupDaemonBinary(context.Context) error {
	g.ops = append(g.ops, "cleanup")

	return nil
}

func (g *fakeBinaryUpgradeGateway) RestartDaemon(context.Context) error {
	g.restartCalls++
	g.ops = append(g.ops, "restart")
	if g.restartErrAt == g.restartCalls {
		return errors.New("restart failed")
	}

	return nil
}

func (g *fakeBinaryUpgradeGateway) WaitHealthy(context.Context) error {
	g.waitHealthyCall++
	g.ops = append(g.ops, "wait_healthy")
	if g.waitHealthyAt == g.waitHealthyCall {
		return errors.New("not healthy")
	}

	return nil
}

func TestLiveBinaryUpgradeActionSwapsAndRollsBackCleanly(t *testing.T) {
	t.Parallel()

	gw := &fakeBinaryUpgradeGateway{}
	action := newLiveBinaryUpgradeAction(time.Second)

	if err := action(t.Context(), nil, gw); err != nil {
		t.Fatalf("live binary upgrade action failed: %v", err)
	}

	wantOps := []string{
		"swap",
		"restart",
		"wait_healthy",
		"rollback",
		"restart",
		"wait_healthy",
	}
	if !slices.Equal(gw.ops, wantOps) {
		t.Fatalf("gateway ops = %v, want %v", gw.ops, wantOps)
	}
}

func TestLiveBinaryUpgradeActionCleansUpAndRestartsOnUpgradeFailure(t *testing.T) {
	t.Parallel()

	gw := &fakeBinaryUpgradeGateway{
		waitHealthyAt: 1,
	}
	action := newLiveBinaryUpgradeAction(time.Second)

	if err := action(t.Context(), nil, gw); err == nil {
		t.Fatal("live binary upgrade action = nil, want error")
	}

	wantOps := []string{
		"swap",
		"restart",
		"wait_healthy",
		"cleanup",
		"restart",
		"wait_healthy",
	}
	if !slices.Equal(gw.ops, wantOps) {
		t.Fatalf("gateway ops = %v, want %v", gw.ops, wantOps)
	}
}

func TestLiveBinaryUpgradeActionCleansUpOnSwapFailureWithoutRestart(t *testing.T) {
	t.Parallel()

	gw := &fakeBinaryUpgradeGateway{
		swapErr: errors.New("disk full"),
	}
	action := newLiveBinaryUpgradeAction(time.Second)

	if err := action(t.Context(), nil, gw); err == nil {
		t.Fatal("live binary upgrade action = nil, want error")
	}

	wantOps := []string{
		"swap",
		"cleanup",
	}
	if !slices.Equal(gw.ops, wantOps) {
		t.Fatalf("gateway ops = %v, want %v", gw.ops, wantOps)
	}
}
