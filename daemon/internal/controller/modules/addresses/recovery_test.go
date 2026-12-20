package addresses

import (
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/netif"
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
