package controller

// Forwarding status tests verify that Controller keeps forwarding.StatusUnknown
// while an initial OVS apply is pending, transitions to StatusUp and StatusDown
// as reconciliation succeeds or fails, and invokes OnForwardingStatus outside
// the controller mutex.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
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

func discardTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestControllerOVSInitialApplyPendingKeepsUnknown(t *testing.T) {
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
	var observed []forwarding.FamilyStatus
	var ctrl *Controller
	ctrl = &Controller{
		cfg: Config{
			Role:        roleWAN,
			Connections: connections,
			LiveState:   store,
			OnForwardingStatus: func(status forwarding.FamilyStatus) {
				// Calling ForwardingStatus inside the callback proves the lock
				// is released before OnForwardingStatus runs.
				if stored := ctrl.ForwardingStatus(); stored != status {
					t.Errorf("stored status = %+v, callback status = %+v", stored, status)
				}

				observed = append(observed, status)
			},
		},
		log:     discardTestLogger(),
		role:    roleWAN,
		modules: []Module{ovsMod},
		env:     &Env{},
		forwardingStatus: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}

	ctx := context.Background()
	ctrl.reconcileAll(ctx, ctrl.log)
	got := ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUnknown || got.IPv6 != forwarding.StatusUnknown {
		t.Fatalf("status while initial OVS apply pending = %+v, want unknown", got)
	}

	ovsMod.pending = false
	ovsMod.applied = true
	ovsMod.reconcileErr = nil
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUp || got.IPv6 != forwarding.StatusUp {
		t.Fatalf("status after initial OVS apply succeeded = %+v, want up", got)
	}

	ovsMod.applied = false
	ovsMod.reconcileErr = errors.New("OVS bridge missing")
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusDown || got.IPv6 != forwarding.StatusDown {
		t.Fatalf("status after OVS apply error = %+v, want down", got)
	}

	wantObserved := []forwarding.FamilyStatus{
		{IPv4: forwarding.StatusUnknown, IPv6: forwarding.StatusUnknown},
		{IPv4: forwarding.StatusUp, IPv6: forwarding.StatusUp},
		{IPv4: forwarding.StatusDown, IPv6: forwarding.StatusDown},
	}
	if !slices.Equal(observed, wantObserved) {
		t.Fatalf("OnForwardingStatus sequence = %+v, want %+v", observed, wantObserved)
	}
}
