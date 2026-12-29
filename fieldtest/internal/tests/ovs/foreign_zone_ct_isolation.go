package ovs

// Foreign conntrack zone isolation scenario (MWAN-748) verifies that rotating
// isp-a's DHCPv4 lease from 203.0.113.10 to 203.0.113.20 flushes zone 4 only
// and leaves active TCP connections in foreign conntrack zone 30 intact even
// when zone 30 translates to the exact same public IPv4 address (203.0.113.10).
//
// Example:
//
//	Running ct-flush-foreign-zone-isolation opens 4 active TCP connections in
//	zone 4 (203.0.113.10) and 4 in zone 30 (also 203.0.113.10), rotates isp-a
//	to 203.0.113.20, verifies all 4 zone-4 sockets fail echo while all 4
//	zone-30 sockets keep echoing with zero drops, and verifies >= 90% hardware
//	offload at MTU 1500 and MTU 1600.

import (
	_ "embed"
	"errors"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ct_flush_foreign_zone_isolation_network.json
var ctFlushForeignZoneNetworkJSON []byte

const (
	ctFlushForeignZoneID = "ct-flush-foreign-zone-isolation"

	foreignZoneISPADstPort   = 48900
	foreignZonePeerDstPort   = 48901
	foreignZonePostDstPort   = 48910
	foreignZoneISPABaseSrc   = 23500
	foreignZonePeerBaseSrc   = 23600
	foreignZoneStreamISPASrc = 48990
	foreignZoneStreamISPADst = 48991
	foreignZoneStreamPeerSrc = 48992
	foreignZoneStreamPeerDst = 48993
)

var errCTFlushForeignZoneDropped = errors.New(
	"foreign zone 30 TCP connection dropped during zone 4 flush",
)

// CTFlushForeignZoneIsolation returns the
// ct-flush-foreign-zone-isolation P0 scenario
// definition (MWAN-748).
//
// Callstack: cli > tests > [ct-flush-foreign-zone-isolation]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newCTFlushForeignZoneIsolation (foreign_zone_ct_isolation.go)
//   - defaultCTFlushIsoTiming (two_isp_ct_isolation.go)
//
// What it does:
//  1. Configures isp-a with DHCPv4 NAT44 in
//     zone 4 and a foreign static NAT44 rule in
//     zone 30 using the identical initial public
//     IPv4 address (203.0.113.10).
//  2. Opens 4 active TCP connections in zone 4
//     and 4 in zone 30, rotates isp-a to
//     203.0.113.20, verifies all 4 zone-4 sockets
//     fail echo while all 4 zone-30 sockets stay
//     intact, and opens 12 new zone-4 TCP
//     connections on 203.0.113.20.
//  3. Runs post-rotation bidirectional UDP
//     streams across both zones verifying zero
//     loss, >= 90% hardware offload, and zero BGP
//     route withdrawal at MTU 1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"ct-flush-foreign-zone-isolation" and proves
//	NXT_CT_FLUSH filters by conntrack zone at MTU
//	1500 and MTU 1600.
func CTFlushForeignZoneIsolation() runner.Test {
	return newCTFlushForeignZoneIsolation(defaultCTFlushIsoTiming())
}

func newCTFlushForeignZoneIsolation(timing ctFlushIsoTiming) runner.Test {
	return newCTFlushIsolationTest(
		ctIsolationSpec{
			id: ctFlushForeignZoneID,
			summary: "Verify NXT_CT_FLUSH on zone 4 lease change flushes zone 4 while keeping " +
				"foreign zone 30 TCP connections with the same NAT IP intact",
			networkJSON:   ctFlushForeignZoneNetworkJSON,
			ports:         foreignZoneIsolationPorts(),
			streamPrefix:  "ct-fzone-",
			peerPublicIP:  netip.MustParseAddr("203.0.113.10"),
			peerLabel:     "zone30",
			peerDropErr:   errCTFlushForeignZoneDropped,
			ispADstPort:   foreignZoneISPADstPort,
			peerDstPort:   foreignZonePeerDstPort,
			postDstPort:   foreignZonePostDstPort,
			ispABaseSrc:   foreignZoneISPABaseSrc,
			peerBaseSrc:   foreignZonePeerBaseSrc,
			streamISPASrc: foreignZoneStreamISPASrc,
			streamISPADst: foreignZoneStreamISPADst,
			streamPeerSrc: foreignZoneStreamPeerSrc,
			streamPeerDst: foreignZoneStreamPeerDst,
		},
		timing,
	)
}

func foreignZoneIsolationPorts() []runner.HostPort {
	ports := multiISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == ispBNamespace && ports[idx].Link == linkISPB {
			ports[idx].Routes = append(
				ports[idx].Routes,
				runner.HostRoute{
					Dst: netip.MustParsePrefix("203.0.113.10/32"),
					Via: netip.MustParseAddr("198.51.101.10"),
				},
			)
		}
	}

	return ports
}
