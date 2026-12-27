package host

// Pure-Go RFC 4861 unsolicited ICMPv6 Neighbor Advertisement wire encoding for
// announcing a rotated interface MAC address to the IPv6 all-nodes multicast
// group (ff02::1).
//
// Example:
//
//	BuildUnsolicitedNAFrame(mac, net.ParseIP("2001:db8:30::ffff")) returns an
//	86-byte Ethernet+IPv6+ICMPv6 Neighbor Advertisement frame with Override set
//	and Target Link-Layer Address option carrying mac.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
)

const (
	ndpEthernetHeaderLen      = 14
	ndpIPv6HeaderLen          = 40
	ndpICMPv6HeaderLen        = 24
	ndpTargetLLAOOptionLen    = 8
	ndpICMPv6PayloadLen       = ndpICMPv6HeaderLen + ndpTargetLLAOOptionLen
	ndpUnsolicitedNAFrameLen  = ndpEthernetHeaderLen + ndpIPv6HeaderLen + ndpICMPv6PayloadLen
	ndpEthernetAddrLen        = 6
	etherTypeIPv6             = 0x86dd
	ndpHopLimit               = 255
	icmpv6TypeNeighborAdvert  = 136
	icmpv6CodeNeighborAdvert  = 0
	ndpFlagOverride           = 0x20
	ndpOptTargetLinkLayerAddr = 2
	ndpOptLinkLayerAddrUnits  = 1
)

var (
	errNDPInvalidMAC  = errors.New("unsolicited NA requires 6-byte Ethernet MAC")
	errNDPInvalidIPv6 = errors.New("unsolicited NA requires valid IPv6 address")
)

// BuildUnsolicitedNAFrame encodes an Ethernet frame carrying an unsolicited
// ICMPv6 Neighbor Advertisement (Type 136, Code 0, Override flag) addressed to
// all-nodes multicast ff02::1 (33:33:00:00:00:01) with Target Link-Layer
// Address option set to mac.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	sendLinkUnsolicitedNA (garp_linux.go)
//
// What it does:
//  1. Validates that mac is 6 bytes and ipv6 is an IPv6 address.
//  2. Writes the 14-byte Ethernet header, 40-byte IPv6 header (Hop Limit 255),
//     and 32-byte ICMPv6 Neighbor Advertisement with Target Link-Layer Address.
//  3. Computes the RFC 4443 ICMPv6 checksum over the IPv6 pseudo-header.
//
// Example:
//
//	The returned slice is 86 bytes long with EtherType 0x86DD and ICMPv6 type
//	136 at byte offset 54.
func BuildUnsolicitedNAFrame(mac net.HardwareAddr, ipv6 net.IP) ([]byte, error) {
	if len(mac) != ndpEthernetAddrLen {
		slog.Error("unsolicited NA MAC length invalid", "len", len(mac), "err", errNDPInvalidMAC)

		return nil, fmt.Errorf("%w: got %d bytes", errNDPInvalidMAC, len(mac))
	}

	if ipv6 == nil || ipv6.To4() != nil {
		slog.Error("unsolicited NA IPv6 address invalid", "ip", ipv6, "err", errNDPInvalidIPv6)

		return nil, fmt.Errorf("%w: %v", errNDPInvalidIPv6, ipv6)
	}

	ip16 := ipv6.To16()
	srcAddr, ok := netip.AddrFromSlice(ip16)
	if !ok || !srcAddr.Is6() {
		slog.Error("unsolicited NA IPv6 address parse failed", "ip", ipv6, "err", errNDPInvalidIPv6)

		return nil, fmt.Errorf("%w: %v", errNDPInvalidIPv6, ipv6)
	}

	allNodesAddr := netip.MustParseAddr("ff02::1")
	allNodes16 := allNodesAddr.As16()
	src16 := srcAddr.As16()

	frame := make([]byte, ndpUnsolicitedNAFrameLen)

	// Ethernet header (14 bytes).
	copy(frame[0:6], []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x01})
	copy(frame[6:12], mac)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv6)

	// IPv6 header (40 bytes).
	ipHdr := frame[ndpEthernetHeaderLen : ndpEthernetHeaderLen+ndpIPv6HeaderLen]
	ipHdr[0] = ipv6VersionByte
	binary.BigEndian.PutUint16(ipHdr[4:6], ndpICMPv6PayloadLen)
	ipHdr[6] = protoICMPv6
	ipHdr[7] = ndpHopLimit
	copy(ipHdr[8:24], src16[:])
	copy(ipHdr[24:40], allNodes16[:])

	// ICMPv6 Neighbor Advertisement (24 bytes) + Target Link-Layer Address option (8 bytes).
	icmp := frame[ndpEthernetHeaderLen+ndpIPv6HeaderLen:]
	icmp[0] = icmpv6TypeNeighborAdvert
	icmp[1] = icmpv6CodeNeighborAdvert
	icmp[4] = ndpFlagOverride
	copy(icmp[8:24], src16[:])
	icmp[24] = ndpOptTargetLinkLayerAddr
	icmp[25] = ndpOptLinkLayerAddrUnits
	copy(icmp[26:32], mac)

	checksum := IPv6UpperChecksum(srcAddr, allNodesAddr, protoICMPv6, icmp)
	binary.BigEndian.PutUint16(icmp[2:4], checksum)

	return frame, nil
}
