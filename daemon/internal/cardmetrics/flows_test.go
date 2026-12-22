package cardmetrics_test

// Unit tests for conntrack tuple aggregation verify IPv4/IPv6 counts, per-zone
// totals, distinct IPv6 destination tracking, and unique SNAT port counting.
//
// Example:
//
//	Input:  5 tuples (2 SNAT IPv4 sharing one port, 1 SNAT IPv4 new port, 2 IPv6 to 1 dest)
//	Output: Total 5, IPv6Destinations 1, UniqueNATPorts 2

import (
	"net/netip"
	"testing"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func TestAggregateConntrackTuplesCountsZonesIPv6AndNATPorts(t *testing.T) {
	t.Parallel()

	ctLimit := uint32(1000)
	natLimit := uint32(64512)

	tuples := []cardmetrics.ConntrackTuple{
		makeTestCTTuple(1, "10.0.0.2", "198.51.100.1", "203.0.113.10", 40001),
		makeTestCTTuple(1, "10.0.0.3", "198.51.100.2", "203.0.113.10", 40001),
		makeTestCTTuple(1, "10.0.0.4", "198.51.100.3", "203.0.113.10", 40002),
		makeTestCTTuple(2, "2001:db8:1::1", "2001:db8:9::5", "2001:db8:1::1", 50000),
		makeTestCTTuple(2, "2001:db8:1::2", "2001:db8:9::5", "2001:db8:1::2", 50001),
	}

	got := cardmetrics.AggregateConntrackTuples(tuples, &ctLimit, &natLimit)
	if got.Total != 5 || got.IPv4Count != 3 || got.IPv6Count != 2 {
		t.Fatalf("unexpected family totals: %+v", got)
	}

	if got.IPv6Destinations != 1 {
		t.Fatalf("expected 1 distinct IPv6 destination, got %d", got.IPv6Destinations)
	}

	if got.UniqueNATPorts != 2 || len(got.NATPortsByAddress) != 1 ||
		got.NATPortsByAddress[0].Address != "203.0.113.10" ||
		got.NATPortsByAddress[0].Limit != 64512 {
		t.Fatalf("unexpected NAT port pool stats: %+v", got.NATPortsByAddress)
	}

	if len(got.Zones) != 2 || got.Zones[0].Zone != 1 || got.Zones[0].IPv4Count != 3 ||
		got.Zones[1].Zone != 2 || got.Zones[1].IPv6Count != 2 {
		t.Fatalf("unexpected zone counts: %+v", got.Zones)
	}
}

func makeTestCTTuple(
	zone uint16,
	origSrc string,
	origDst string,
	replyDst string,
	replyDstPort uint16,
) cardmetrics.ConntrackTuple {
	var tuple cardmetrics.ConntrackTuple
	tuple.Zone = zone
	tuple.OrigSrc = netip.MustParseAddr(origSrc)
	tuple.OrigDst = netip.MustParseAddr(origDst)
	tuple.ReplyDst = netip.MustParseAddr(replyDst)
	tuple.ReplyDstPort = replyDstPort

	return tuple
}
