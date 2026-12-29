// Package ovs declares OVS dataplane fieldtest scenarios for BGP return
// routing, BGP community pinning, DSCP and VLAN steering, and IPv4 1:1 DNAT.
//
// Example:
//
//	ovs.BGPReturnRouting() builds the bgp-return-routing runner.Test with
//	embedded OVS network.json, config.toml, and BIRD configuration.
package ovs

import (
	"context"
	"encoding/binary"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	defaultRatePPS             = 1000
	defaultSendTTL             = 64
	routedExpectTTL            = 63
	defaultMinChipSharePercent = 90
	probeNamespace             = "probe"
	ispNamespace               = "isp"
	linkProbeNIC               = "nic0"
	linkISPNIC                 = "nic1"
)

func defaultOffloadCheck(allowAlerts []string) *runner.OffloadCheck {
	return &runner.OffloadCheck{
		RequireOffloadedFlows:   true,
		MinChipSharePercent:     defaultMinChipSharePercent,
		MaxStuckDropFlows:       0,
		AllowAlerts:             allowAlerts,
		RequireAlerts:           nil,
		MinTable0RefreshDelta:   0,
		MaxTable0RefreshDelta:   nil,
		MaxChipInternalOOBDelta: nil,
		MaxHairpinOOBDelta:      nil,
	}
}

type dualStackSpec struct {
	namePrefix    string
	sendNS        string
	recvNS        string
	probeV4       netip.Addr
	translatedV4  netip.Addr
	ispV4         netip.Addr
	innerV6       netip.Addr
	innerV6Prefix netip.Addr
	outerV6Prefix netip.Addr
	ispV6         netip.Addr
	portProbeV4   uint16
	portISPV4     uint16
	portProbeV6   uint16
	portISPV6     uint16
	portProbeV6In uint16
	portISPV6In   uint16
}

type dualStackTestSpec struct {
	id          string
	summary     string
	networkJSON []byte
	configTOML  []byte
	birdConf    []byte
	ports       []runner.HostPort
	streams     dualStackSpec
	action      func(ctx context.Context, host runner.Host, gw runner.Gateway) error
}

func newDualStackTest(spec dualStackTestSpec) runner.Test {
	return runner.Test{
		ID:          spec.id,
		Summary:     spec.summary,
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: spec.networkJSON,
			ConfigTOML:  spec.configTOML,
		},
		Ports:        spec.ports,
		BIRDConfig:   spec.birdConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{1500, 1600},
		Streams:                  dualStackStreams(spec.streams),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   spec.action,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func udpStream(
	name string,
	sendNS string,
	recvNS string,
	src netip.AddrPort,
	dst netip.AddrPort,
	expectedSrc netip.AddrPort,
	expectedDst netip.AddrPort,
	replyTo string,
) runner.Stream {
	return runner.Stream{
		Name:   name,
		SendNS: sendNS,
		RecvNS: recvNS,
		Packet: runner.Packet{
			Src:  src,
			Dst:  dst,
			TTL:  defaultSendTTL,
			DSCP: 0,
		},
		Expected: runner.Packet{
			Src:  expectedSrc,
			Dst:  expectedDst,
			TTL:  routedExpectTTL,
			DSCP: 0,
		},
		RatePPS:         defaultRatePPS,
		ReplyTo:         replyTo,
		PayloadMTUMinus: 0,
	}
}

func dualStackStreams(spec dualStackSpec) []runner.Stream {
	translatedV6 := translateNPTv648(spec.innerV6, spec.innerV6Prefix, spec.outerV6Prefix)
	v4OutName := spec.namePrefix + "ipv4-out"

	return []runner.Stream{
		udpStream(
			v4OutName,
			spec.sendNS,
			spec.recvNS,
			netip.AddrPortFrom(spec.probeV4, spec.portProbeV4),
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			netip.AddrPortFrom(spec.translatedV4, 0),
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			"",
		),
		udpStream(
			spec.namePrefix+"ipv4-reply",
			spec.recvNS,
			spec.sendNS,
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			netip.AddrPortFrom(spec.translatedV4, 0),
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			netip.AddrPortFrom(spec.probeV4, spec.portProbeV4),
			v4OutName,
		),
		udpStream(
			spec.namePrefix+"ipv6-out",
			spec.sendNS,
			spec.recvNS,
			netip.AddrPortFrom(spec.innerV6, spec.portProbeV6),
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6),
			netip.AddrPortFrom(translatedV6, spec.portProbeV6),
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6),
			"",
		),
		udpStream(
			spec.namePrefix+"ipv6-in",
			spec.recvNS,
			spec.sendNS,
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6In),
			netip.AddrPortFrom(translatedV6, spec.portProbeV6In),
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6In),
			netip.AddrPortFrom(spec.innerV6, spec.portProbeV6In),
			"",
		),
	}
}

func translateNPTv648(
	inner netip.Addr,
	innerPrefix netip.Addr,
	outerPrefix netip.Addr,
) netip.Addr {
	inBytes := inner.As16()
	inPfx := innerPrefix.As16()
	outPfx := outerPrefix.As16()

	inSum := onesCompAdd(
		onesCompAdd(binary.BigEndian.Uint16(inPfx[0:2]), binary.BigEndian.Uint16(inPfx[2:4])),
		binary.BigEndian.Uint16(inPfx[4:6]),
	)
	outSum := onesCompAdd(
		onesCompAdd(binary.BigEndian.Uint16(outPfx[0:2]), binary.BigEndian.Uint16(outPfx[2:4])),
		binary.BigEndian.Uint16(outPfx[4:6]),
	)
	adj := onesCompAdd(inSum, ^outSum)

	var out [16]byte
	copy(out[0:6], outPfx[0:6])
	copy(out[6:16], inBytes[6:16])

	const onesCompNegZero uint16 = 0xffff

	adjusted := onesCompAdd(binary.BigEndian.Uint16(inBytes[6:8]), adj)
	if adjusted == onesCompNegZero {
		adjusted = 0
	}

	binary.BigEndian.PutUint16(out[6:8], adjusted)

	return netip.AddrFrom16(out)
}

func onesCompAdd(left uint16, right uint16) uint16 {
	sum := left + right
	if sum < left {
		sum++
	}

	return sum
}
