//go:build linux && netns

package wanroutes

import (
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestReconcileKeepsCoveredIPv4RoutesAndWithdrawsReadiness(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	module := fixture.module
	const (
		covered = "198.18.0.0/29"
		missing = "198.19.0.0/16"
	)
	module.cfg.InternalNetworksV4 = []string{missing, covered}

	if err := module.Reconcile(ctx, module.Log); !errors.Is(err, errUncoveredInternalIPv4Network) {
		t.Fatalf(
			"reconcile with uncovered prefix = %v, want %v",
			err,
			errUncoveredInternalIPv4Network,
		)
	}
	checkInternalIPv4Routes(t, module, false, []string{covered})

	addFixtureAddress(t, tunnelRouteInternal, "198.19.0.1/16")
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	checkInternalIPv4Routes(t, module, true, []string{covered, missing})
}

func checkInternalIPv4Routes(t *testing.T, module *Module, ready bool, prefixes []string) {
	t.Helper()
	snapshot := module.Env.LiveState.Snapshot()
	if tunnel := snapshot.Routing[tunnelRouteID]; !tunnel.V6Ready {
		t.Errorf("IPv6 tunnel routing = %+v, want ready", tunnel)
	}

	rules := providerRules(t.Context(), t, module)
	for _, wan := range module.cfg.WANs {
		if wan.TranslationV4 == nil {
			continue
		}

		routing := snapshot.Routing[wan.Key()]
		if routing.V4Ready != ready {
			t.Errorf("WAN %s IPv4 readiness = %t, want %t", wan.Key(), routing.V4Ready, ready)
		}
		if !ready && routing.V4Reason != reasonInternalRoutesUnavailable {
			t.Errorf("WAN %s IPv4 readiness reason = %q", wan.Key(), routing.V4Reason)
		}

		rule := installedRule{family: familyV4, priority: wan.FwMarkPrio, tableID: wan.TableID}
		if rules[rule] != ready {
			t.Errorf("WAN %s IPv4 mark rule present = %t, want %t", wan.Key(), rules[rule], ready)
		}

		routes, err := netif.ListTableRoutes(t.Context(), module.Log, familyV4, wan.TableID)
		if err != nil {
			t.Fatal(err)
		}

		var installed []string
		for _, route := range routes {
			if route.Protocol == internalConnectedProtocol {
				installed = append(installed, route.Dest)
			}
		}
		slices.Sort(installed)
		if !slices.Equal(installed, prefixes) {
			t.Errorf("WAN table %d internal routes = %v, want %v", wan.TableID, installed, prefixes)
		}
	}
}

func TestReconcileCopiesConnectedIPv6Routes(t *testing.T) {
	enterPrivateNetworkNamespace(t)
	ctx := t.Context()
	module := newNamespaceModule(t, wanstate.New())
	module.cfg.WANs = module.cfg.WANs[:len(presentProviders)]
	buildProviderLinks(ctx, t, module)

	connected := netif.RouteSpec{
		Family:   familyV6,
		Dest:     "2001:db8:42::/64",
		Dev:      module.cfg.InternalInterfaces[0],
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
				return route.Dest == connected && route.Dev == module.cfg.InternalInterfaces[0] &&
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
