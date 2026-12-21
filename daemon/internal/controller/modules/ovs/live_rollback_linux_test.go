//go:build linux && cgo && netns

package ovs

// Real-OVS namespace tests verify live port rollback and fast switch restart
// recovery against ovsdb-server and ovs-vswitchd. For example, when ovs-vswitchd
// rejects a newly added VXLAN port missing remote_ip on an active bridge, mwan
// removes that broken port, leaves ofport_request unset on unmodified dynamic
// ports, and continues updating OpenFlow rules for WAN health and DHCPv4 lease
// changes while the rejected port edit backs off.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/ovstest"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestLivePortRollbackUpdatesRealOpenFlowOnRestoredPortsAndRetriesOnSIGHUP(t *testing.T) {
	ovstest.Run(t, testLivePortRollbackUpdatesRealOpenFlowAndRetriesOnSIGHUP)
}

func testLivePortRollbackUpdatesRealOpenFlowAndRetriesOnSIGHUP(
	t *testing.T,
	sw *ovstest.Switch,
) {
	ctx := t.Context()
	var currentMu sync.Mutex
	current := reconciliationBridge(t, sw, "br-live-rb")
	current.PortRetryMaxMillis = 35000
	current.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "wan-b", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	current.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:      "primary-wan",
			Priority:  200,
			Condition: &ovsconfig.Condition{HealthyConnection: "wan-a"},
			Match: []ovsconfig.Match{
				{Field: "in_port", Value: "lan"},
				{Field: "ip", Value: ""},
			},
			Actions: []ovsconfig.Action{
				{ID: 1, Name: "set_field", Argument: "${dhcpv4:wan-a}->ip_src"},
				{ID: 2, Name: "output", Argument: "wan-a"},
			},
		},
		{
			Name:      "backup-wan",
			Priority:  100,
			Condition: &ovsconfig.Condition{UnhealthyConnection: "wan-a"},
			Match: []ovsconfig.Match{
				{Field: "in_port", Value: "lan"},
				{Field: "ip", Value: ""},
			},
			Actions: []ovsconfig.Action{
				{ID: 1, Name: "output", Argument: "wan-b"},
			},
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		currentMu.Lock()
		defer currentMu.Unlock()

		return cloneOVSConfig(current), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk
	var retryMu sync.Mutex
	var retryCh chan time.Time
	mod.retryAfter = func(time.Duration) (<-chan time.Time, func()) {
		ch := make(chan time.Time, 1)
		retryMu.Lock()
		retryCh = ch
		retryMu.Unlock()

		return ch, func() {}
	}

	store := wanstate.New()
	setTestDHCPv4Lease(store, "wan-a", "198.51.100.10")
	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {
			Verdict:   wanstate.HealthHealthy,
			V4Verdict: wanstate.HealthHealthy,
		},
	})

	recorder := new(ovsAlertRecorder)
	requests := make(chan string, 32)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, store, 10*time.Second)
	env.Alerts = controller.WrapNotifier(recorder)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	waitForModuleApplied(t, ctx, mod, logger, requests, "initial live bridge apply")

	wanARow := readTestInterface(t, ctx, current, "wan-a")
	wanBRow := readTestInterface(t, ctx, current, "wan-b")
	lanRow := readTestInterface(t, ctx, current, "lan")
	if wanARow.OFPortRequest != nil || wanBRow.OFPortRequest != nil || lanRow.OFPortRequest != nil {
		t.Fatalf(
			"initial dynamic ports pinned ofport_request: wan-a=%s wan-b=%s lan=%s",
			formatOptionalInt(wanARow.OFPortRequest),
			formatOptionalInt(wanBRow.OFPortRequest),
			formatOptionalInt(lanRow.OFPortRequest),
		)
	}

	wanAPort := *wanARow.OpenFlow
	wanBPort := *wanBRow.OpenFlow
	initialFlows := runReconciliationOFCTL(t, current, "dump-flows")
	if !strings.Contains(initialFlows, "198.51.100.10") {
		t.Fatalf("initial flows missing bound DHCPv4 lease 198.51.100.10: %s", initialFlows)
	}

	// Add a broken VXLAN port missing remote_ip so ovs-vswitchd rejects the port change.
	rejected := cloneOVSConfig(current)
	rejected.Ports = append(
		cloneOVSPorts(current.Ports),
		ovsconfig.Port{
			Name:    "vx-bad",
			Type:    "vxlan",
			Options: []ovsconfig.Option{{Name: "key", Value: "77"}},
		},
	)
	currentMu.Lock()
	current = rejected
	currentMu.Unlock()

	rollErr := waitForModuleResult(t, ctx, mod, logger, requests, "broken VXLAN port rollback")
	if !errors.Is(rollErr, errInterfaceRejected) {
		t.Fatalf("broken VXLAN port error = %v, want errInterfaceRejected", rollErr)
	}

	assertZeroForwardingImpact(t, rollErr)
	if _, ready := mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after live port rollback, want true")
	}

	// Verify vx-bad was removed and unmodified dynamic ports retained nil ofport_request.
	assertPortAbsentFromOVSDB(t, ctx, sw.DatabaseSocket, "vx-bad")
	for _, portName := range []string{"wan-a", "wan-b", "lan"} {
		row := readTestInterface(t, ctx, current, portName)
		if row.OFPortRequest != nil {
			t.Fatalf(
				"unmodified dynamic port %s got ofport_request=%s during rollback, want <nil>",
				portName,
				formatOptionalInt(row.OFPortRequest),
			)
		}
	}

	nextCfgAfterRollback := readOVSNextCfg(t, ctx, sw.DatabaseSocket)

	// Update DHCPv4 lease and WAN health during backoff; OpenFlow rules update without port edits.
	clk.Advance(2 * time.Second)
	setTestDHCPv4Lease(store, "wan-a", "198.51.100.88")
	leaseErr := waitForModuleResult(t, ctx, mod, logger, requests, "backoff lease rule update")
	if !errors.Is(leaseErr, errInterfaceRejected) {
		t.Fatalf("backoff lease update error = %v, want errInterfaceRejected", leaseErr)
	}

	assertZeroForwardingImpact(t, leaseErr)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != nextCfgAfterRollback {
		t.Fatalf(
			"OpenFlow-only lease update mutated OVSDB next_cfg from %s to %s",
			nextCfgAfterRollback,
			got,
		)
	}

	leaseFlows := runReconciliationOFCTL(t, current, "dump-flows")
	if !strings.Contains(leaseFlows, "198.51.100.88") {
		t.Fatalf("backoff OpenFlow update did not install new lease 198.51.100.88: %s", leaseFlows)
	}

	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {
			Verdict:   wanstate.HealthUnhealthy,
			V4Verdict: wanstate.HealthUnhealthy,
		},
	})
	healthErr := waitForModuleResult(t, ctx, mod, logger, requests, "backoff health rule update")
	if !errors.Is(healthErr, errInterfaceRejected) {
		t.Fatalf("backoff health update error = %v, want errInterfaceRejected", healthErr)
	}

	assertZeroForwardingImpact(t, healthErr)
	failoverFlows := runReconciliationOFCTL(t, current, "dump-flows")
	wantBackupOut := fmt.Sprintf("output:%d", wanBPort)
	wantPrimaryOut := fmt.Sprintf("output:%d", wanAPort)
	if !strings.Contains(failoverFlows, wantBackupOut) &&
		!strings.Contains(failoverFlows, `output:"wan-b"`) {
		t.Fatalf("backoff health update did not enable wan-b flow: %s", failoverFlows)
	}

	if strings.Contains(failoverFlows, wantPrimaryOut) ||
		strings.Contains(failoverFlows, `output:"wan-a"`) {
		t.Fatalf("backoff health update left unhealthy wan-a flow installed: %s", failoverFlows)
	}

	// Test SIGHUP clearing rolledBack immediately when an external OpenFlow rejection clears.
	external := cloneOVSConfig(rejected)
	external.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1500)},
		{Name: "wan-b", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	badGroup := cloneOVSConfig(external)
	badGroup.OpenFlow.Flows = append(
		cloneOpenFlowConfig(external.OpenFlow).Flows,
		ovsconfig.Flow{
			Name:     "missing-group",
			Priority: 50,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: "lan"}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "group", Argument: "999"}},
		},
	)
	currentMu.Lock()
	current = badGroup
	currentMu.Unlock()

	groupRejErr := waitForModuleResult(t, ctx, mod, logger, requests, "missing group 999 rollback")
	if !errors.Is(groupRejErr, errOpenFlowRejected) {
		t.Fatalf("missing group error = %v, want errOpenFlowRejected", groupRejErr)
	}

	checkPortMTU(t, badGroup, "wan-a", 1600)

	// SIGHUP clears rolledBack so firing Reconfigure immediately retries without advancing clk.
	if err := mod.Reconfigure(ctx, loader); err != nil {
		t.Fatalf("Reconfigure on SIGHUP failed: %v", err)
	}

	retryAfterSIGHUP := waitForModuleResult(t, ctx, mod, logger, requests, "immediate SIGHUP retry")
	if !errors.Is(retryAfterSIGHUP, errOpenFlowRejected) {
		t.Fatalf("SIGHUP immediate retry error = %v, want errOpenFlowRejected", retryAfterSIGHUP)
	}

	// Also verify backoff timer expiry retries automatically when group 999 exists or config recovers.
	retryMu.Lock()
	armedCh := retryCh
	retryMu.Unlock()
	if armedCh == nil {
		t.Fatal("port rollback did not arm retryAfter timer")
	}

	clk.Advance(10 * time.Second)
	sendChannel(t, armedCh, clk.Now(), "real-OVS backoff retry timer")
	waitForRequestReason(t, requests, "retry rolled-back OVS port change", "real-OVS retry wakeup")
}

func TestRealOVSFastSwitchRestartReinstallsRules(t *testing.T) {
	ovstest.Run(t, testRealOVSFastSwitchRestartReinstallsRules)
}

func testRealOVSFastSwitchRestartReinstallsRules(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	cfg := reconciliationBridge(t, sw, "br-fast-restart")
	cfg.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	cfg.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "fast-forward",
			Priority: 155,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: "lan"}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "wan-a"}},
		},
	}

	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return cloneOVSConfig(cfg), nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	requests := make(chan string, 32)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, wanstate.New(), time.Hour)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	waitForModuleApplied(t, ctx, mod, logger, requests, "initial fast-restart bridge setup")

	const foreignCookie = "cookie=0x4321"
	runReconciliationOFCTL(t, cfg, "add-flow", foreignCookie+",table=9,priority=10,actions=drop")
	if before := runReconciliationOFCTL(t, cfg, "dump-flows"); !strings.Contains(
		before,
		"priority=155",
	) || !strings.Contains(before, foreignCookie) {
		t.Fatalf("unexpected flows before fast switch restart: %s", before)
	}

	// Stop and immediately restart ovs-vswitchd before invoking mod.Reconcile.
	drainRequestReasons(requests)
	sw.StopSwitch(t)
	waitForRequestReason(
		t,
		requests,
		"OpenFlow monitor disconnected",
		"fast restart monitor disconnect",
	)
	sw.StartSwitch(t)
	waitForRequestReason(
		t,
		requests,
		"OpenFlow monitor connected",
		"fast restart monitor reconnect",
	)

	// Drive reconciliation after the monitor has already reconnected to the empty switch.
	waitForModuleApplied(t, ctx, mod, logger, requests, "post-fast-restart rule reinstall")

	after := runReconciliationOFCTL(t, cfg, "dump-flows")
	if strings.Contains(after, foreignCookie) {
		t.Fatalf("restarted ovs-vswitchd retained unowned sentinel flow: %s", after)
	}

	if !strings.Contains(after, "priority=155") {
		t.Fatalf("fast switch restart did not reinstall priority=155 rule: %s", after)
	}
}

func assertPortAbsentFromOVSDB(
	t *testing.T,
	ctx context.Context,
	socket string,
	portName string,
) {
	t.Helper()

	db, err := connect(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	row := portRow{Name: portName}
	if getErr := db.Get(ctx, &row); !errors.Is(getErr, client.ErrNotFound) {
		t.Fatalf("port %q remained in OVSDB after rollback: err=%v", portName, getErr)
	}
}
