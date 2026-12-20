package bgpsessions_test

// OVS mode still needs BGP to originate configured routes. A test session uses a
// loopback neighbor and checks the advertisement in mwan's live session state.
// For example, the ExportAlways rule records 2001:db8:ab::/48 as advertised.

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/bgpsessions"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestOVSAdvertisesConfiguredPrefixWithoutKernelRouting(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:ab::/48")
	session := bgpsessions.Session{
		WANRef: controller.WANRef{ID: "upstream", Name: "upstream", Iface: "lo"},
		Config: bgp.SessionConfig{
			Name:             "upstream",
			Families:         []bgp.Family{bgp.FamilyIPv6Unicast},
			RouterID:         netip.MustParseAddr("192.0.2.1"),
			LocalASN:         64512,
			RemoteASN:        64513,
			PeerAddress:      netip.IPv6Loopback(),
			PeerPort:         179,
			KeepaliveSeconds: 1,
			RouteMetric:      101,
			HoldSeconds:      3,
			Export: []bgp.ExportRule{
				{Prefix: prefix, Mode: bgp.ExportAlways, NextHop: netip.IPv6Loopback()},
			},
		},
	}
	instance, err := bgpsessions.New(bgpsessions.Config{
		OVSDataplane: true,
		Sessions:     []bgpsessions.Session{session},
		StateFile:    filepath.Join(t.TempDir(), "sessions.json"),
	})
	if err != nil {
		t.Fatal(err)
	}

	module := instance.(*bgpsessions.Module)
	store := wanstate.New()
	log := slog.New(slog.DiscardHandler)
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

	store.SetConnections([]interfaceintent.Connection{
		{ID: "upstream", Name: "lo", IPv6: new(interfaceintent.IPv6)},
	})

	for _, verdict := range []string{"not-ready", "ready", "not-ready", "ready"} {
		store.SetReadiness("upstream", "ipv6", verdict)
		module.OnFamilyReadiness(ctx, log)
		states := store.Snapshot().BGPSessions["upstream"]
		if len(states) != 1 ||
			slices.Contains(states[0].Advertised, prefix) != (verdict == "ready") {
			t.Fatalf("IPv6 readiness %s, exported %s: %+v", verdict, prefix, states)
		}
	}
}
