package bgp_test

// A live IPv6 peer observes the OVS provider's export across readiness changes.
// The test uses the peer's received routes to check withdrawal and recovery.

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/bgpsessions"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestOVSProviderChangesPeerAdvertisement(t *testing.T) {
	loopback := netip.IPv6Loopback()
	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	session := baseSessionConfig("upstream", externalPeerASN, peer)
	session.RouteMetric = 101
	prefix := netip.MustParsePrefix("2001:db8:ab::/48")
	session.Export = []bgp.ExportRule{
		{Prefix: prefix, Mode: bgp.ExportAlways, NextHop: netip.MustParseAddr("2001:db8:ffff::2")},
	}

	instance, err := bgpsessions.New(bgpsessions.Config{
		OVSDataplane: true,
		StateFile:    filepath.Join(t.TempDir(), "sessions.json"),
		Sessions: []bgpsessions.Session{
			{WANRef: controller.WANRef{ID: "wan-a", Name: "wan-a", Iface: "lo"}, Config: session},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	module := instance.(*bgpsessions.Module)
	store := wanstate.New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: "wan-a", Name: "lo", IPv6: new(interfaceintent.IPv6)},
	})

	log := sessionLogger()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	if err := module.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	for _, ready := range []string{"ready", "not-ready", "ready"} {
		store.SetReadiness("wan-a", "ipv6", ready)
		module.OnFamilyReadiness(ctx, log)
		if ready == "ready" {
			waitReceived(t, peer, prefix)
		} else {
			waitReceived(t, peer)
		}
	}
}
