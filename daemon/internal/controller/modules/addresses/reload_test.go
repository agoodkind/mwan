//go:build linux

package addresses

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
)

func TestReloadKeepsRunningClientsUntilReconcile(t *testing.T) {
	t.Parallel()

	const connectionID = "isp-a"
	cfg := Config{
		Connections: []interfaceintent.Connection{
			{ID: connectionID, Name: "wan0", Owner: interfaceintent.OwnerMWAN},
		},
		StateFile: filepath.Join(t.TempDir(), "addresses.json"),
	}
	runtime, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	module, ok := runtime.(*Module)
	if !ok {
		t.Fatalf("New returned %T, want *Module", runtime)
	}

	ctx4, stop4 := context.WithCancel(t.Context())
	defer stop4()
	ctx6, stop6 := context.WithCancel(t.Context())
	defer stop6()

	module.sessions[connectionID] = &dhcpSession{cancel: stop4}
	module.dhcpv6Sessions[connectionID] = &dhcpv6Session{cancel: stop6}
	if err := module.Init(t.Context(), &controller.Env{Log: slog.Default()}); err != nil {
		t.Fatal(err)
	}

	cfg.Connections = nil
	if err := module.Reconfigure(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	if ctx4.Err() != nil || ctx6.Err() != nil {
		t.Fatal("address clients stopped before reconciliation")
	}

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatal(err)
	}

	if ctx4.Err() == nil || ctx6.Err() == nil {
		t.Fatal("address clients still run after their WAN was removed")
	}
}
