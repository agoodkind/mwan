//go:build linux && netns

package wanroutes

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestReconcileCopiesConnectedIPv6Routes(t *testing.T) {
	enterPrivateNetworkNamespace(t)
	ctx := t.Context()
	module := newNamespaceModule(t, wanstate.New())
	module.cfg.WANs = module.cfg.WANs[:len(presentProviders)]
	buildProviderLinks(ctx, t, module)

	connected := netif.RouteSpec{
		Family:   familyV6,
		Dest:     "2001:db8:42::/64",
		Dev:      module.cfg.InternalIface,
		TableID:  unix.RT_TABLE_MAIN,
		Metric:   100,
		Protocol: unix.RTPROT_STATIC,
	}
	foreign := connected
	foreign.TableID = module.cfg.WANs[0].TableID
	foreign.Dest = "2001:db8:43::/64"

	for _, route := range []netif.RouteSpec{connected, foreign} {
		if err := netif.ReconcileTableRoute(ctx, module.Log, route); err != nil {
			t.Fatalf("install route %+v: %v", route, err)
		}
	}

	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}

	checkProviderConnectedRoutes(t, module, connected.Dest, foreign.Dest, true)
	if err := netif.DeleteTableRoute(ctx, module.Log, connected); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}

	checkProviderConnectedRoutes(t, module, connected.Dest, foreign.Dest, false)
}

func checkProviderConnectedRoutes(
	t *testing.T,
	module *Module,
	connected string,
	foreign string,
	wantConnected bool,
) {
	t.Helper()
	for index, wan := range module.cfg.WANs {
		routes, err := netif.ListTableRoutes(t.Context(), module.Log, familyV6, wan.TableID)
		if err != nil {
			t.Fatal(err)
		}

		connectedPresent := slices.ContainsFunc(
			routes,
			func(route netif.CurrentRoute) bool {
				return route.Dest == connected && route.Dev == module.cfg.InternalIface &&
					route.Via == "" && route.Protocol == internalConnectedProtocol
			},
		)
		if connectedPresent != wantConnected {
			t.Errorf(
				"table %d: connected route presence = %t, want %t",
				wan.TableID,
				connectedPresent,
				wantConnected,
			)
		}

		foreignPresent := slices.ContainsFunc(
			routes,
			func(route netif.CurrentRoute) bool {
				return route.Dest == foreign && route.Protocol == unix.RTPROT_STATIC
			},
		)
		if index == 0 && !foreignPresent {
			t.Errorf("table %d lost the foreign route %s", wan.TableID, foreign)
		}
	}
}
