package ovs

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

type fakeOpenFlowClient struct {
	applyErr error
	calls    int
}

func (f *fakeOpenFlowClient) ReadPreservedSwitch(context.Context, ovsconfig.Config) (bool, error) {
	return false, nil
}

func (f *fakeOpenFlowClient) ApplyRules(
	context.Context,
	ovsconfig.Config,
	map[string]wanstate.MemberHealth,
	bool,
) error {
	f.calls++

	return f.applyErr
}

type fakeDBClient struct {
	closed bool
}

func (f *fakeDBClient) Close() { f.closed = true }

func (f *fakeDBClient) ReadBridgeSnapshot(context.Context, string) (BridgeSnapshot, error) {
	return BridgeSnapshot{}, nil
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time { return f.now }

func (f fakeClock) After(time.Duration) <-chan time.Time { return nil }

type fakeLinkOps struct {
	mac net.HardwareAddr
}

func (f fakeLinkOps) LookupLocalMAC(string) (net.HardwareAddr, error) {
	return f.mac, nil
}

func (f fakeLinkOps) EnsurePacketTrapVethPair(context.Context, string, string) error {
	return nil
}

func TestModuleLifecycleAndOutcome(t *testing.T) {
	t.Parallel()

	of := &fakeOpenFlowClient{}
	db := &fakeDBClient{}
	deps := Dependencies{
		OpenFlow: of,
		DB:       db,
		Links:    fakeLinkOps{mac: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
		Clock:    fakeClock{now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		return ovsconfig.Config{Bridge: "br-test"}, nil
	})

	mod, err := NewModule(loader, deps)
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}

	if !mod.InitialApplyPending() {
		t.Fatal("expected InitialApplyPending true before first Reconcile")
	}

	if err := mod.Init(t.Context(), &controller.Env{}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if err := mod.Reconcile(t.Context(), nil); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	if of.calls != 1 {
		t.Fatalf("got %d ApplyRules calls, want 1", of.calls)
	}

	if mod.InitialApplyPending() {
		t.Fatal("expected InitialApplyPending false after Reconcile")
	}

	_, outcome := mod.OpenFlowOutcome()
	if outcome != ApplyOutcomeApplied {
		t.Fatalf("got outcome %s, want applied", outcome)
	}

	if _, active := mod.OpenFlowApplied(); !active {
		t.Fatal("expected OpenFlowApplied active after Reconcile")
	}

	if err := mod.Shutdown(t.Context(), nil); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	if !db.closed {
		t.Fatal("expected Shutdown to close DBClient")
	}
}

func TestModuleReconcileError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("boom")
	of := &fakeOpenFlowClient{applyErr: wantErr}
	loader := Loader(func() (ovsconfig.Config, error) {
		return ovsconfig.Config{Bridge: "br-test"}, nil
	})

	mod, err := NewModule(loader, Dependencies{OpenFlow: of})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}

	err = mod.Reconcile(t.Context(), nil)
	if !errors.Is(err, wantErr) {
		t.Fatalf("got error %v, want %v", err, wantErr)
	}

	if mod.InitialApplyPending() {
		t.Fatal("expected InitialApplyPending false after failed Reconcile")
	}
}
