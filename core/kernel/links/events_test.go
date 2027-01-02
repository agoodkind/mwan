package links

import (
	"log/slog"
	"testing"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

func TestBridgeUplinkReturnVerifiesOwnedDHCPv4Lease(t *testing.T) {
	t.Parallel()

	const bridge = "wanbr0"
	var verified []string
	handler := &controller.LinkReadyHandler{}
	handler.Set(func(name string) { verified = append(verified, name) })
	module := &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		connections: []interfaceintent.Connection{
			{
				Name:  bridge,
				Owner: interfaceintent.OwnerMWAN,
				Link:  &interfaceintent.Link{Kind: interfaceintent.KindBridge},
			},
		},
	}
	module.InitBase(
		&controller.Env{Log: slog.Default(), OnLinkReady: handler},
		"module",
		moduleName,
	)

	for _, iface := range []string{"unused0", bridge} {
		event := netstate.Event{Kind: netstate.EvUplinkReturned, Iface: iface, Reason: "wanport0"}
		if err := module.OnKernelEvent(t.Context(), slog.Default(), event); err != nil {
			t.Fatal(err)
		}
	}

	if len(verified) != 1 || verified[0] != bridge {
		t.Fatalf("DHCPv4 verification requests = %v, want %s", verified, bridge)
	}
}
