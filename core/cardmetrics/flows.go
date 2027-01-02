package cardmetrics

// Pure conntrack tuple aggregation summarizes netfilter connection tracking
// entries by address family, conntrack zone, distinct IPv6 destinations, and
// unique translated source ports per NAT address.
//
// Example:
//
//	Input:  3 tuples across zone 1 (2 SNAT IPv4 sharing one translated IP, 1 IPv6)
//	Output: ConntrackMetrics with Total 3, IPv6Destinations 1, and UniqueNATPorts 2

import (
	"math"
	"net/netip"
	"slices"
)

// ConntrackTuple holds the address and port fields extracted from one Linux
// netfilter conntrack entry for family, zone, IPv6 destination, and NAT pool
// aggregation.
type ConntrackTuple struct {
	Zone         uint16
	OrigSrc      netip.Addr
	OrigDst      netip.Addr
	ReplyDst     netip.Addr
	ReplyDstPort uint16
}

type conntrackAccumulator struct {
	zones     map[uint16]*ConntrackZoneMetric
	ipv6Dests map[netip.Addr]struct{}
	natPorts  map[netip.Addr]map[uint16]struct{}
}

// AggregateConntrackTuples summarizes netfilter conntrack tuples into family
// totals, zone totals, distinct IPv6 destinations, and unique NAT port counts.
//
// Example:
//
//	Input:  tuples slice with 10 IPv4 and 4 IPv6 entries, conntrackLimit 1000, natPortLimit 64512
//	Output: ConntrackMetrics with Total 14, per-zone counts, and per-NAT-IP port usage
func AggregateConntrackTuples(
	tuples []ConntrackTuple,
	configuredLimit *uint32,
	natPortLimit *uint32,
) *ConntrackMetrics {
	var out ConntrackMetrics
	if configuredLimit != nil {
		out.ConfiguredLimit = new(*configuredLimit)
	}

	if natPortLimit != nil {
		out.NATPortLimit = new(*natPortLimit)
	}

	var acc conntrackAccumulator
	acc.zones = make(map[uint16]*ConntrackZoneMetric)
	acc.ipv6Dests = make(map[netip.Addr]struct{})
	acc.natPorts = make(map[netip.Addr]map[uint16]struct{})

	for _, tuple := range tuples {
		recordConntrackTuple(&out, &acc, tuple)
	}

	out.IPv6Destinations = clampUint32(len(acc.ipv6Dests))
	out.Zones = sortedZoneMetrics(acc.zones)
	out.NATPortsByAddress, out.UniqueNATPorts = sortedNATPools(acc.natPorts, natPortLimit)

	return &out
}

func recordConntrackTuple(
	out *ConntrackMetrics,
	acc *conntrackAccumulator,
	tuple ConntrackTuple,
) {
	out.Total++
	isV6 := tuple.OrigSrc.Is6() || tuple.OrigDst.Is6()

	zoneMetric, exists := acc.zones[tuple.Zone]
	if !exists {
		var metric ConntrackZoneMetric
		metric.Zone = tuple.Zone
		zoneMetric = &metric
		acc.zones[tuple.Zone] = zoneMetric
	}

	if isV6 {
		out.IPv6Count++
		zoneMetric.IPv6Count++
		if tuple.OrigDst.IsValid() {
			acc.ipv6Dests[tuple.OrigDst] = struct{}{}
		}
	} else {
		out.IPv4Count++
		zoneMetric.IPv4Count++
	}

	if !tuple.OrigSrc.IsValid() || !tuple.ReplyDst.IsValid() ||
		tuple.OrigSrc == tuple.ReplyDst || tuple.ReplyDstPort == 0 {
		return
	}

	portsForIP, ok := acc.natPorts[tuple.ReplyDst]
	if !ok {
		portsForIP = make(map[uint16]struct{})
		acc.natPorts[tuple.ReplyDst] = portsForIP
	}

	portsForIP[tuple.ReplyDstPort] = struct{}{}
}

func sortedZoneMetrics(zones map[uint16]*ConntrackZoneMetric) []ConntrackZoneMetric {
	result := make([]ConntrackZoneMetric, 0, len(zones))

	for _, zone := range zones {
		result = append(result, *zone)
	}

	compareZone := func(left, right ConntrackZoneMetric) int {
		return int(left.Zone) - int(right.Zone)
	}
	slices.SortFunc(result, compareZone)

	return result
}

func sortedNATPools(
	natPorts map[netip.Addr]map[uint16]struct{},
	natPortLimit *uint32,
) ([]NATPoolMetric, uint32) {
	var totalUnique uint32
	pools := make([]NATPoolMetric, 0, len(natPorts))

	for addr, portSet := range natPorts {
		count := clampUint32(len(portSet))
		totalUnique += count

		var pool NATPoolMetric
		pool.Address = addr.String()
		pool.UniquePorts = count
		if natPortLimit != nil {
			pool.Limit = *natPortLimit
		}

		pools = append(pools, pool)
	}

	comparePool := func(left, right NATPoolMetric) int {
		if left.Address < right.Address {
			return -1
		}

		if left.Address > right.Address {
			return 1
		}

		return 0
	}
	slices.SortFunc(pools, comparePool)

	return pools, totalUnique
}

func clampUint32(value int) uint32 {
	if value <= 0 {
		return 0
	}

	if value > math.MaxUint32 {
		return math.MaxUint32
	}

	return uint32(value)
}
