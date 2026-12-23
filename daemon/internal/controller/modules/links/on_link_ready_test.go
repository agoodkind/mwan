package links

import (
	"log/slog"
	"testing"

	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
)

func TestLinkReturnNotifiesOnLinkReadyOnce(t *testing.T) {
	t.Parallel()

	var readyIfaces []string
	handler := &controller.LinkReadyHandler{}
	handler.Set(func(iface string) { readyIfaces = append(readyIfaces, iface) })

	module := &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		observed:   map[string]bool{"wan0": true},
		linkDown:   make(map[string]bool),
	}
	module.InitBase(
		&controller.Env{
			Log:              slog.Default(),
			OnLinkReady:      handler,
			RequestReconcile: func(string) {},
		},
		"module",
		moduleName,
	)

	// A spurious EvLinkUp while the link was never down must not fire OnLinkReady.
	upEvent := netif.Event{Kind: netif.EvLinkUp, Iface: "wan0"}
	module.onObservedEvent(t.Context(), slog.Default(), upEvent)
	if len(readyIfaces) != 0 {
		t.Fatalf("OnLinkReady fired without prior link down: %v", readyIfaces)
	}

	// EvLinkDown followed by EvLinkUp notifies OnLinkReady once.
	downEvent := netif.Event{Kind: netif.EvLinkDown, Iface: "wan0"}
	module.onObservedEvent(t.Context(), slog.Default(), downEvent)
	module.onObservedEvent(t.Context(), slog.Default(), upEvent)
	if len(readyIfaces) != 1 || readyIfaces[0] != "wan0" {
		t.Fatalf("OnLinkReady notifications = %v, want [wan0]", readyIfaces)
	}
}
