package prefixdelegation

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

type fakeFallback struct {
	value netip.Prefix
	found bool
	err   error
}

func (fallback fakeFallback) Prefix(context.Context, string) (netip.Prefix, bool, error) {
	return fallback.value, fallback.found, fallback.err
}

type fakeLeaseStore struct {
	prefixes map[string]netip.Prefix
}

func (store fakeLeaseStore) Get(iface string) (netstate.DHCPv6PDLease, bool) {
	prefix, ok := store.prefixes[iface]
	if !ok {
		return netstate.DHCPv6PDLease{}, false
	}

	return netstate.DHCPv6PDLease{
		Prefixes: []netstate.DelegatedPrefix{
			{
				Prefix:     prefix,
				ValidUntil: time.Now().Add(time.Hour),
			},
		},
	}, true
}

func TestAssignmentSourceUsesNewOwnershipAfterReload(t *testing.T) {
	t.Parallel()

	const iface = "wan1"
	ownedPrefix := netip.MustParsePrefix("2001:db8:1::/56")
	legacyPrefix := netip.MustParsePrefix("2001:db8:2::/56")
	leases := fakeLeaseStore{prefixes: map[string]netip.Prefix{}}

	var connections []interfaceintent.Connection
	source := NewAssignmentSource(
		func() []interfaceintent.Connection { return connections },
		leases,
		fakeFallback{value: legacyPrefix, found: true},
	)

	checkPrefix := func(want netip.Prefix) {
		t.Helper()
		got, ok, err := source.Prefix(t.Context(), iface)
		if err != nil || !ok || got != want {
			t.Fatalf("prefix = %s, found = %v, err = %v, want %s", got, ok, err, want)
		}
	}

	checkPrefix(legacyPrefix)

	connections = []interfaceintent.Connection{{Name: iface, Owner: interfaceintent.OwnerMWAN}}
	leases.prefixes[iface] = ownedPrefix
	checkPrefix(ownedPrefix)
}

func TestDefaultSourceValidatesIfaceAndProbes(t *testing.T) {
	t.Parallel()

	want := netip.MustParsePrefix("2001:db8:abcd::/56")
	source := New(
		nil,
		func(_ context.Context, iface string) (netip.Prefix, bool, error) {
			if iface != "enwan0" {
				return netip.Prefix{}, false, nil
			}

			return want, true, nil
		},
	)

	got, ok, err := source.Prefix(t.Context(), "enwan0")
	if err != nil || !ok || got != want {
		t.Fatalf("got (%s, %v, %v), want (%s, true, nil)", got, ok, err, want)
	}

	_, ok, err = source.Prefix(t.Context(), "enwan1")
	if err != nil || ok {
		t.Fatalf("missing route got (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	for _, bad := range []string{"", "wan/0", "wan\x00"} {
		_, ok, err = source.Prefix(t.Context(), bad)
		if err == nil || ok {
			t.Fatalf("invalid iface %q got (ok=%v, err=%v), want error", bad, ok, err)
		}
	}
}

func TestDefaultSourceWrapsProbeErrorAndRejectsNilProbe(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("netlink boom")
	source := New(
		nil,
		func(context.Context, string) (netip.Prefix, bool, error) {
			return netip.Prefix{}, false, sentinel
		},
	)

	_, ok, err := source.Prefix(t.Context(), "enwan0")
	if ok || !errors.Is(err, sentinel) {
		t.Fatalf("got (ok=%v, err=%v), want wrapped %v", ok, err, sentinel)
	}

	nilProbeSource := New(nil, nil)
	_, ok, err = nilProbeSource.Prefix(t.Context(), "enwan0")
	if ok || !errors.Is(err, errRouteLookupNil) {
		t.Fatalf("got (ok=%v, err=%v), want %v", ok, err, errRouteLookupNil)
	}
}

func TestAssignmentSourceRejectsNilFallbackAndHandlesMissingLease(t *testing.T) {
	t.Parallel()

	source := NewAssignmentSource(nil, nil, nil)
	_, ok, err := source.Prefix(t.Context(), "wan0")
	if ok || !errors.Is(err, errFallbackNil) {
		t.Fatalf("got (ok=%v, err=%v), want %v", ok, err, errFallbackNil)
	}

	ownedSource := NewAssignmentSource(
		func() []interfaceintent.Connection {
			return []interfaceintent.Connection{{Name: "wan0", Owner: interfaceintent.OwnerMWAN}}
		},
		nil,
		fakeFallback{value: netip.MustParsePrefix("2001:db8:2::/56"), found: true},
	)
	_, ok, err = ownedSource.Prefix(t.Context(), "wan0")
	if ok || err != nil {
		t.Fatalf("nil lease store got (ok=%v, err=%v), want (false, nil)", ok, err)
	}
}
