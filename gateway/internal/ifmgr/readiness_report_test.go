package ifmgr

// Readiness report tests verify that Daemon keeps undetermined status while an
// initial OVS apply is pending and computes per-family clean-stop retention
// flags accurately for OVS and Linux kernel dataplanes.
//
// Example:
//
//	kernel dataplane with non-retaining WAN BGP IPv6 sets ipv6_stays_in_place=false

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

type fakePendingOVSModule struct {
	BaseModule
	pending      bool
	applied      bool
	reconcileErr error
}

func (m *fakePendingOVSModule) Init(_ context.Context, env *Env) error {
	m.InitBase(env, "module", m.Name())

	return nil
}

func (m *fakePendingOVSModule) Reconcile(_ context.Context, _ *slog.Logger) error {
	return m.reconcileErr
}

func (m *fakePendingOVSModule) OpenFlowApplied() (map[string]wanstate.MemberHealth, bool) {
	return nil, m.applied
}

func (m *fakePendingOVSModule) InitialApplyPending() bool {
	return m.pending
}

type fakeBGPRetentionModule struct {
	BaseModule
	configured map[string]bool
	retained   map[string]bool
}

func (m *fakeBGPRetentionModule) Init(_ context.Context, env *Env) error {
	m.InitBase(env, "module", m.Name())

	return nil
}

func (*fakeBGPRetentionModule) Reconcile(_ context.Context, _ *slog.Logger) error {
	return nil
}

func (m *fakeBGPRetentionModule) ProviderRoutesRetainedOnShutdown(id string) (bool, bool) {
	if !m.configured[id] {
		return false, false
	}

	return true, m.retained[id]
}

type fakeKernelRoutingModule struct {
	BaseModule
	store *wanstate.Store
	id    string
}

func (m *fakeKernelRoutingModule) Init(_ context.Context, env *Env) error {
	m.InitBase(env, "module", m.Name())

	return nil
}

func (m *fakeKernelRoutingModule) Reconcile(_ context.Context, _ *slog.Logger) error {
	routing := map[string]wanstate.MemberRouting{
		m.id: {
			SelectionEnabled: true,
			V4Ready:          true,
			V6Ready:          true,
		},
	}
	m.store.SetRouting(1, routing)

	return nil
}

func discardTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestDaemonOVSInitialApplyPendingKeepsNotDetermined(t *testing.T) {
	connections := []interfaceintent.Connection{
		{
			ID:    "isp-a",
			Name:  "wan0",
			Roles: interfaceintent.RoleProvider,
			IPv4:  &interfaceintent.IPv4{},
			IPv6:  &interfaceintent.IPv6{},
		},
	}
	store := wanstate.New()
	store.SetConnections(connections)
	store.SetFirewallProtection("isp-a", "ipv4", firewallReady)
	store.SetFirewallProtection("isp-a", "ipv6", firewallReady)

	ovsMod := &fakePendingOVSModule{
		BaseModule:   NewBaseModule("ovs"),
		pending:      true,
		applied:      false,
		reconcileErr: errors.New("OVS configuration apply in progress"),
	}
	daemon := &Daemon{
		cfg: DaemonConfig{
			Role:        roleWAN,
			Connections: connections,
			LiveState:   store,
		},
		log:     discardTestLogger(),
		role:    roleWAN,
		modules: []Module{ovsMod},
		env:     &Env{},
		forwardingReport: forwardingready.Report{
			IPv4: forwardingready.StatusNotDetermined,
			IPv6: forwardingready.StatusNotDetermined,
		},
	}

	ctx := context.Background()
	daemon.reconcileAll(ctx, daemon.log)
	got := daemon.ForwardingReadinessReport()
	if got.IPv4 != forwardingready.StatusNotDetermined ||
		got.IPv6 != forwardingready.StatusNotDetermined {
		t.Fatalf("report while initial OVS apply pending = %+v, want not_determined", got)
	}

	ovsMod.pending = false
	ovsMod.applied = true
	ovsMod.reconcileErr = nil
	daemon.reconcileAll(ctx, daemon.log)
	got = daemon.ForwardingReadinessReport()
	if got.IPv4 != forwardingready.StatusReady || got.IPv6 != forwardingready.StatusReady {
		t.Fatalf("report after initial OVS apply succeeded = %+v, want ready", got)
	}

	ovsMod.applied = false
	ovsMod.reconcileErr = errors.New("OVS bridge missing")
	daemon.reconcileAll(ctx, daemon.log)
	got = daemon.ForwardingReadinessReport()
	if got.IPv4 != forwardingready.StatusNotReady || got.IPv6 != forwardingready.StatusNotReady {
		t.Fatalf("report after OVS apply error = %+v, want not_ready", got)
	}
}

type cleanStopCase struct {
	name   string
	ovs    bool
	bgpMod *fakeBGPRetentionModule
	wantV4 bool
	wantV6 bool
}

func TestDaemonCleanStopReportKernelAndOVS(t *testing.T) {
	cases := []cleanStopCase{
		{
			name:   "ovs dataplane keeps both families",
			ovs:    true,
			bgpMod: nil,
			wantV4: true,
			wantV6: true,
		},
		{
			name:   "kernel dataplane without WAN BGP keeps both families",
			ovs:    false,
			bgpMod: nil,
			wantV4: true,
			wantV6: true,
		},
		{
			name: "kernel dataplane with non-retaining WAN BGP deletes IPv6 routes",
			ovs:  false,
			bgpMod: &fakeBGPRetentionModule{
				BaseModule: NewBaseModule("bgp_sessions"),
				configured: map[string]bool{"isp-a": true},
				retained:   map[string]bool{"isp-a": false},
			},
			wantV4: true,
			wantV6: false,
		},
		{
			name: "kernel dataplane with graceful restart WAN BGP keeps both families",
			ovs:  false,
			bgpMod: &fakeBGPRetentionModule{
				BaseModule: NewBaseModule("bgp_sessions"),
				configured: map[string]bool{"isp-a": true},
				retained:   map[string]bool{"isp-a": true},
			},
			wantV4: true,
			wantV6: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runCleanStopCase(t, tc) })
	}
}

func runCleanStopCase(t *testing.T, tc cleanStopCase) {
	t.Helper()

	connections := []interfaceintent.Connection{
		{
			ID:    "isp-a",
			Name:  "wan0",
			Roles: interfaceintent.RoleProvider,
			IPv4:  &interfaceintent.IPv4{},
			IPv6:  &interfaceintent.IPv6{},
		},
	}
	store := wanstate.New()
	store.SetConnections(connections)
	store.SetFirewallProtection("isp-a", "ipv4", firewallReady)
	store.SetFirewallProtection("isp-a", "ipv6", firewallReady)

	var mods []Module
	if tc.ovs {
		ovsMod := &fakePendingOVSModule{
			BaseModule: NewBaseModule("ovs"),
			pending:    false,
			applied:    true,
		}
		mods = append(mods, ovsMod)
	} else {
		routingMod := &fakeKernelRoutingModule{
			BaseModule: NewBaseModule(wanRoutesModule),
			store:      store,
			id:         "isp-a",
		}
		mods = append(mods, routingMod)
	}

	if tc.bgpMod != nil {
		mods = append(mods, tc.bgpMod)
	}

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	daemon := &Daemon{
		cfg: DaemonConfig{
			Role:                   roleWAN,
			Connections:            connections,
			ReconcileInterval:      time.Hour,
			LiveState:              store,
			ForwardingReadySocket:  socketPath,
			ForwardingReadyTimeout: time.Second,
		},
		log:          discardTestLogger(),
		role:         roleWAN,
		modules:      mods,
		reconcileReq: make(chan struct{}, 1),
		forwardingReport: forwardingready.Report{
			IPv4: forwardingready.StatusNotDetermined,
			IPv6: forwardingready.StatusNotDetermined,
		},
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- daemon.Run(runCtx) }()

	readCtx, cancelRead := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelRead()

	var stream *forwardingready.Stream
	var report forwardingready.Report
	deadline := time.Now().Add(3 * time.Second)

	for {
		var err error
		stream, report, err = forwardingready.DialStream(readCtx, socketPath, time.Second)
		if err == nil {
			break
		}

		if time.Now().After(deadline) {
			cancelRun()
			t.Fatalf("daemon readiness socket did not start: %v", err)
		}

		runtime.Gosched()
	}

	defer func() { _ = stream.Close() }()

	for report.IPv4 != forwardingready.StatusReady ||
		report.IPv6 != forwardingready.StatusReady {
		var err error
		report, err = stream.Next(readCtx)
		if err != nil {
			cancelRun()
			t.Fatalf("waiting for ready report: %v", err)
		}
	}

	cancelRun()

	stopped, err := stream.Next(readCtx)
	if err != nil {
		t.Fatalf("waiting for clean stop report: %v", err)
	}

	if !stopped.Stopped {
		t.Fatalf("clean stop report Stopped = false, want true (%+v)", stopped)
	}

	gotV4, gotV6 := stopped.IPv4StaysInPlace, stopped.IPv6StaysInPlace
	if gotV4 != tc.wantV4 || gotV6 != tc.wantV6 {
		t.Fatalf("retention=(%v,%v), want (%v,%v)", gotV4, gotV6, tc.wantV4, tc.wantV6)
	}

	if err := <-runDone; err != nil {
		t.Fatalf("Daemon.Run returned error on clean stop: %v", err)
	}
}
