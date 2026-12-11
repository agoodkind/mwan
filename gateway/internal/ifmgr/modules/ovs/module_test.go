package ovs

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

type otherModuleConfig struct{}

func (otherModuleConfig) ModuleConfigName() string { return "other" }

func TestReconcileUsesCurrentLoaderResult(t *testing.T) {
	calls := 0
	loader := Loader(func() (ovsconfig.Config, error) {
		calls++
		bridge := "br-first"
		if calls > 1 {
			bridge = "br-second"
		}

		return ovsconfig.Config{
			Socket:        "",
			TimeoutMillis: 0,
			Bridge:        bridge,
			DatapathType:  "",
			Offload:       "",
			Ports:         nil,
			OpenFlow:      nil,
		}, nil
	})

	if !loader.EqualSettings(
		Loader(func() (ovsconfig.Config, error) {
			return ovsconfig.Config{
				Socket:        "",
				TimeoutMillis: 0,
				Bridge:        "",
				DatapathType:  "",
				Offload:       "",
				Ports:         nil,
				OpenFlow:      nil,
			}, nil
		}),
	) {
		t.Fatal("EqualSettings returned false for another Loader")
	}

	if loader.EqualSettings(otherModuleConfig{}) {
		t.Fatal("EqualSettings returned true for another ModuleConfig type")
	}

	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	var received []ovsconfig.Config
	mod.setup = func(
		_ context.Context,
		settings ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
	) error {
		received = append(received, settings)

		return nil
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := &ifmgr.Env{
		Connections:          nil,
		Sysctl:               nil,
		Log:                  logger,
		Alerts:               nil,
		RequestReconcile:     nil,
		LiveState:            nil,
		OwnedLinks:           nil,
		OwnedAddresses:       nil,
		NPTAddresses:         nil,
		TunnelEndpointRoutes: nil,
		Delegations:          nil,
		PrepareLocalIPv6:     nil,
		PrepareOwnedLink:     nil,
		OwnedLinkUp:          nil,
		VerifyDHCPv4:         nil,
	}
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatal(err)
	}

	if len(received) != 2 {
		t.Fatalf("setup called %d times, want 2", len(received))
	}

	if received[0].Bridge != "br-first" || received[1].Bridge != "br-second" {
		t.Fatalf(
			"bridges = [%q, %q], want [br-first, br-second]",
			received[0].Bridge,
			received[1].Bridge,
		)
	}
}
