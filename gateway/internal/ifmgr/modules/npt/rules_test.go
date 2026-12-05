package npt

import (
	"net/netip"
	"slices"
	"testing"

	"goodkind.io/mwan/gateway/internal/config"
)

func wanInputForTest() wanRuleInput {
	return wanRuleInput{
		Iface: "enatt0.3242",
		Mappings: []resolvedAddressMapping{
			{
				Internal:  netip.MustParseAddr("3d06:bad:b01:201::1"),
				External:  netip.MustParseAddr("2600:1700:2f71:c80::1"),
				Direction: config.AddressMappingBoth,
			},
			{
				Internal:  netip.MustParseAddr("3d06:bad:b01:200::1"),
				External:  netip.MustParseAddr("2600:1700:2f71:c85::abcd"),
				Direction: config.AddressMappingInbound,
			},
			{
				Internal:  netip.MustParseAddr("3d06:bad:b01:200::1"),
				External:  netip.MustParseAddr("2600:1700:2f71:c80::1"),
				Direction: config.AddressMappingOutbound,
			},
		},
	}
}

func TestBuildWANRules(t *testing.T) {
	t.Parallel()
	input := wanInputForTest()
	first, second, third := input.Mappings[0], input.Mappings[1], input.Mappings[2]
	firstSource := netip.PrefixFrom(first.Internal, 128)
	thirdSource := netip.PrefixFrom(third.Internal, 128)
	want := []natRule{
		{
			Chain:  chainPrerouting,
			Iface:  input.Iface,
			Match:  netip.PrefixFrom(first.External, 128),
			Op:     opDNAT,
			ToAddr: first.Internal,
		},
		{Chain: chainPostrouting, Iface: input.Iface, Match: firstSource, Op: opGuard},
		{
			Chain:  chainPostrouting,
			Iface:  input.Iface,
			Match:  firstSource,
			Op:     opSNAT,
			ToAddr: first.External,
		},
		{
			Chain:  chainPrerouting,
			Iface:  input.Iface,
			Match:  netip.PrefixFrom(second.External, 128),
			Op:     opDNAT,
			ToAddr: second.Internal,
		},
		{Chain: chainPostrouting, Iface: input.Iface, Match: thirdSource, Op: opGuard},
		{
			Chain:  chainPostrouting,
			Iface:  input.Iface,
			Match:  thirdSource,
			Op:     opSNAT,
			ToAddr: third.External,
		},
	}

	if got := buildWANRules(input); !slices.Equal(got, want) {
		t.Fatalf("buildWANRules = %v, want %v", got, want)
	}

	input.Mappings = nil
	if got := buildWANRules(input); len(got) != 0 {
		t.Fatalf("empty mappings produced %v", got)
	}
}
