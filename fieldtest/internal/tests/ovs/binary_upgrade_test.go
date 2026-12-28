package ovs

// Unit tests for live-binary-upgrade (MWAN-775) exercise the atomic swap,
// restart, BGP session establishment polling, rollback, and deferred cleanup
// recovery paths using in-memory fakes with zero sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies live-binary-upgrade waits
//	for GoBGP to report announcing and established peers after each restart,
//	and restores the backup binary if health or BGP recovery fails.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type bgpStatusReply struct {
	status runner.BGPStatus
	err    error
}

type fakeBinaryUpgradeGateway struct {
	runner.Gateway
	ops             []string
	swapErr         error
	restartErrAt    int
	waitHealthyAt   int
	rollbackErr     error
	restartCalls    int
	waitHealthyCall int
	bgpReplies      []bgpStatusReply
	bgpCalls        int
}

func fastBinaryUpgradeTiming(maxAttempts int) binaryUpgradeTiming {
	return binaryUpgradeTiming{
		cleanupTimeout:  time.Second,
		bgpPollInterval: time.Millisecond,
		bgpWaitTimeout:  time.Second,
		bgpMaxAttempts:  maxAttempts,
		after:           func(context.Context, time.Duration) error { return nil },
	}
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

func (g *fakeBinaryUpgradeGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	idx := g.bgpCalls
	g.bgpCalls++
	g.ops = append(g.ops, "bgp_status")
	if idx < len(g.bgpReplies) {
		return g.bgpReplies[idx].status, g.bgpReplies[idx].err
	}

	return establishedBGPStatus(), nil
}

func TestLiveBinaryUpgradeActionSwapsAndRollsBackCleanly(t *testing.T) {
	t.Parallel()

	gw := &fakeBinaryUpgradeGateway{}
	action := newLiveBinaryUpgradeAction(fastBinaryUpgradeTiming(3))

	if err := action(t.Context(), nil, gw); err != nil {
		t.Fatalf("live binary upgrade action failed: %v", err)
	}

	wantOps := []string{
		"swap",
		"restart",
		"wait_healthy",
		"bgp_status",
		"rollback",
		"restart",
		"wait_healthy",
		"bgp_status",
	}
	if !slices.Equal(gw.ops, wantOps) {
		t.Fatalf("gateway ops = %v, want %v", gw.ops, wantOps)
	}
}

func TestLiveBinaryUpgradeActionWaitsForBGPAfterUpgradeAndRollback(t *testing.T) {
	t.Parallel()

	notReady := runner.BGPStatus{
		Announcing:     false,
		AllEstablished: false,
		Peers: []runner.BGPPeerStatus{
			{
				Address:      "10.0.0.2",
				AFI:          "ipv4",
				SessionState: "active",
				Established:  false,
			},
		},
	}
	gw := &fakeBinaryUpgradeGateway{
		bgpReplies: []bgpStatusReply{
			{err: errors.New("transient rpc error")},
			{status: notReady},
			{status: establishedBGPStatus()},
			{status: runner.BGPStatus{Announcing: true, AllEstablished: true, Peers: nil}},
			{status: establishedBGPStatus()},
		},
	}
	action := newLiveBinaryUpgradeAction(fastBinaryUpgradeTiming(5))

	if err := action(t.Context(), nil, gw); err != nil {
		t.Fatalf("live binary upgrade action failed: %v", err)
	}

	wantOps := []string{
		"swap",
		"restart",
		"wait_healthy",
		"bgp_status",
		"bgp_status",
		"bgp_status",
		"rollback",
		"restart",
		"wait_healthy",
		"bgp_status",
		"bgp_status",
	}
	if !slices.Equal(gw.ops, wantOps) {
		t.Fatalf("gateway ops = %v, want %v", gw.ops, wantOps)
	}
}

func TestLiveBinaryUpgradeActionCleansUpAndRestartsOnBGPTimeoutAfterUpgrade(t *testing.T) {
	t.Parallel()

	notReady := runner.BGPStatus{
		Announcing:     false,
		AllEstablished: false,
		Peers:          nil,
	}
	gw := &fakeBinaryUpgradeGateway{
		bgpReplies: []bgpStatusReply{
			{status: notReady},
			{status: notReady},
		},
	}
	action := newLiveBinaryUpgradeAction(fastBinaryUpgradeTiming(2))

	err := action(t.Context(), nil, gw)
	if !errors.Is(err, errBinaryUpgradeBGPTimeout) {
		t.Fatalf("live binary upgrade action err = %v, want %v", err, errBinaryUpgradeBGPTimeout)
	}

	wantOps := []string{
		"swap",
		"restart",
		"wait_healthy",
		"bgp_status",
		"bgp_status",
		"cleanup",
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
	action := newLiveBinaryUpgradeAction(fastBinaryUpgradeTiming(3))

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
	action := newLiveBinaryUpgradeAction(fastBinaryUpgradeTiming(3))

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
