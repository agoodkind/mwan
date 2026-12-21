package addresses

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
)

func TestRetainMappingForLaterDelegatedPrefix(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000000, 0)
	expires := now.Add(time.Minute)
	policy := &config.NPTv6Translation{
		InternalPrefix: netip.MustParsePrefix("fd00:10::/48"),
		ExternalSource: config.PrefixDelegated,
		ExternalPrefix: netip.Prefix{},
		ExpectedPrefix: netip.Prefix{},
		AddressMappings: []config.IPv6AddressMapping{
			{
				Name:            "service",
				Internal:        netip.MustParseAddr("fd00:10::1"),
				ExternalAddress: netip.Addr{},
				ExternalHost:    netip.MustParseAddr("::1"),
				Direction:       config.AddressMappingBoth,
				Delivery:        interfaceintent.DeliveryLocal,
			},
		},
	}
	prefixes := []netif.DelegatedPrefix{
		{
			Prefix:         netip.MustParsePrefix("2001:db8:10::/48"),
			PreferredUntil: expires,
			ValidUntil:     expires.Add(time.Minute),
		},
		{
			Prefix:         netip.MustParsePrefix("2001:db8:20::/48"),
			PreferredUntil: expires,
			ValidUntil:     expires,
		},
	}
	address := netip.MustParseAddr("2001:db8:20::1")
	if !retainsDelegatedMapping(policy, prefixes, now, address) {
		t.Fatalf("recovery did not retain %s from a valid delegation", address)
	}

	if retainsDelegatedMapping(policy, prefixes, expires, address) {
		t.Fatalf("recovery retained %s after its delegation expired", address)
	}
}

func TestReloadKeepsRunningClientsUntilReconcile(t *testing.T) {
	t.Parallel()

	const connectionID = "isp-a"
	cfg := Config{
		Connections: []interfaceintent.Connection{
			{ID: connectionID, Name: "wan0", Owner: interfaceintent.OwnerMWAN},
		},
		StateFile: filepath.Join(t.TempDir(), "addresses.json"),
	}
	module, err := New(cfg)
	if err != nil {
		t.Fatal(err)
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
