package host

// Pure-Go RFC 2131 DHCPv4 wire encoding and decoding helpers shared between
// Linux runtime code and cross-platform unit tests.
//
// Example:
//
//	ParseDHCPv4Request decodes a DHCPDISCOVER frame and BuildDHCPv4Reply
//	encodes a DHCPOFFER carrying option 53, 54, 51, 1, 3, and 255.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	dhcpv4BootRequest = 1
	dhcpv4BootReply   = 2
	dhcpv4DefaultHT   = 1
	dhcpv4DefaultHLen = 6
	dhcpv4MaxHLen     = 16
	dhcpv4HeaderLen   = 236
	dhcpv4CookieLen   = 4
	dhcpv4MinFrameLen = dhcpv4HeaderLen + dhcpv4CookieLen
	dhcpv4MinReplyLen = 300
	dhcpv4FlagBcast   = 0x8000

	dhcpv4OffOp     = 0
	dhcpv4OffHType  = 1
	dhcpv4OffHLen   = 2
	dhcpv4OffXID    = 4
	dhcpv4OffFlags  = 10
	dhcpv4OffCIAddr = 12
	dhcpv4OffYIAddr = 16
	dhcpv4OffSIAddr = 20
	dhcpv4OffGIAddr = 24
	dhcpv4OffCHAddr = 28
	dhcpv4OffCookie = 236
	dhcpv4OffOpts   = 240

	dhcpv4OptPad       = 0
	dhcpv4OptSubnet    = 1
	dhcpv4OptRouter    = 3
	dhcpv4OptReqIP     = 50
	dhcpv4OptLeaseTime = 51
	dhcpv4OptMsgType   = 53
	dhcpv4OptServerID  = 54
	dhcpv4OptEnd       = 255

	dhcpv4OptIPv4Len = 4
	dhcpv4OptU32Len  = 4
	dhcpv4OptByteLen = 1
	dhcpv4IPv4Bits   = 32

	// DHCPv4MsgDiscover is RFC 2131 message type 1 (DHCPDISCOVER).
	DHCPv4MsgDiscover uint8 = 1
	// DHCPv4MsgOffer is RFC 2131 message type 2 (DHCPOFFER).
	DHCPv4MsgOffer uint8 = 2
	// DHCPv4MsgRequest is RFC 2131 message type 3 (DHCPREQUEST).
	DHCPv4MsgRequest uint8 = 3
	// DHCPv4MsgAck is RFC 2131 message type 5 (DHCPACK).
	DHCPv4MsgAck uint8 = 5
	// DHCPv4MsgNak is RFC 2131 message type 6 (DHCPNAK).
	DHCPv4MsgNak uint8 = 6
)

var (
	errDHCPv4PacketTooShort   = errors.New("DHCPv4 packet shorter than 240-byte minimum")
	errDHCPv4NotRequest       = errors.New("DHCPv4 packet op is not BOOTREQUEST")
	errDHCPv4InvalidHLen      = errors.New("DHCPv4 packet hardware address length exceeds 16")
	errDHCPv4BadMagicCookie   = errors.New("DHCPv4 packet magic cookie does not match RFC 2131")
	errDHCPv4TruncatedOption  = errors.New("DHCPv4 packet contains truncated option")
	errDHCPv4MissingMsgType   = errors.New("DHCPv4 packet missing option 53 message type")
	errDHCPv4SpecMissingLink  = errors.New("DHCPv4 server requires non-empty Link")
	errDHCPv4SpecInvalidIP    = errors.New("DHCPv4 server requires valid IPv4 addresses")
	errDHCPv4SpecInvalidMask  = errors.New("DHCPv4 server PrefixLen must be in range 0..32")
	errDHCPv4SpecInvalidLease = errors.New("DHCPv4 server LeaseDuration must be at least 1s")
)

func dhcpv4MagicCookie() [dhcpv4CookieLen]byte {
	return [dhcpv4CookieLen]byte{99, 130, 83, 99}
}

// DHCPv4Request holds decoded fields from an
// incoming RFC 2131 client message.
type DHCPv4Request struct {
	HType       uint8
	HLen        uint8
	XID         uint32
	Flags       uint16
	CIAddr      [dhcpv4OptIPv4Len]byte
	GIAddr      [dhcpv4OptIPv4Len]byte
	CHAddr      [dhcpv4MaxHLen]byte
	MsgType     uint8
	ServerID    netip.Addr
	RequestedIP netip.Addr
}

// ValidateDHCPv4ServerSpec checks that spec
// provides a link name, IPv4 addresses, a valid
// prefix length, and a positive lease duration.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	StartDHCPv4Server (dhcpv4_linux.go)
//	BuildDHCPv4Reply (dhcpv4.go)
//
// What it does:
//  1. Verifies Link is non-empty.
//  2. Verifies ServerIP, ClientIP, and RouterIP
//     are valid IPv4 addresses.
//  3. Verifies PrefixLen is 0..32 and
//     LeaseDuration is at least 1 second.
//
// Example:
//
//	A spec offering 203.0.113.10/24 from
//	203.0.113.1 with a 5m lease passes.
func ValidateDHCPv4ServerSpec(spec runner.DHCPv4ServerSpec) error {
	if spec.Link == "" {
		return errDHCPv4SpecMissingLink
	}

	if !spec.ServerIP.Is4() || !spec.ClientIP.Is4() || !spec.RouterIP.Is4() {
		return errDHCPv4SpecInvalidIP
	}

	if spec.PrefixLen < 0 || spec.PrefixLen > dhcpv4IPv4Bits {
		slog.Error(
			"invalid DHCPv4 prefix length",
			"prefix_len",
			spec.PrefixLen,
			"err",
			errDHCPv4SpecInvalidMask,
		)

		return fmt.Errorf("%w: %d", errDHCPv4SpecInvalidMask, spec.PrefixLen)
	}

	leaseSeconds := int64(spec.LeaseDuration / time.Second)
	if leaseSeconds < 1 || leaseSeconds > math.MaxUint32 {
		slog.Error(
			"invalid DHCPv4 lease duration",
			"lease",
			spec.LeaseDuration,
			"err",
			errDHCPv4SpecInvalidLease,
		)

		return fmt.Errorf("%w: %s", errDHCPv4SpecInvalidLease, spec.LeaseDuration)
	}

	return nil
}

// ParseDHCPv4Request decodes an RFC 2131
// BOOTREQUEST datagram and extracts its DHCP
// message type and optional server identifier.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	handleDHCPv4Packet (dhcpv4_linux.go)
//
// What it does:
//  1. Verifies minimum length, BOOTREQUEST op,
//     hardware length, and RFC 2131 magic cookie.
//  2. Parses TLV options to extract option 53
//     (message type) and option 54 (server ID).
//
// Example:
//
//	Decoding a DHCPDISCOVER returns MsgType 1
//	with the client XID and MAC preserved.
func ParseDHCPv4Request(packet []byte) (DHCPv4Request, error) {
	var empty DHCPv4Request
	if len(packet) < dhcpv4MinFrameLen {
		slog.Error("DHCPv4 packet too short", "bytes", len(packet), "err", errDHCPv4PacketTooShort)

		return empty, fmt.Errorf("%w: got %d bytes", errDHCPv4PacketTooShort, len(packet))
	}

	if packet[dhcpv4OffOp] != dhcpv4BootRequest {
		slog.Error(
			"DHCPv4 packet op is not BOOTREQUEST",
			"op",
			packet[dhcpv4OffOp],
			"err",
			errDHCPv4NotRequest,
		)

		return empty, fmt.Errorf("%w: %d", errDHCPv4NotRequest, packet[dhcpv4OffOp])
	}

	if packet[dhcpv4OffHLen] > dhcpv4MaxHLen {
		slog.Error(
			"DHCPv4 packet hlen invalid",
			"hlen",
			packet[dhcpv4OffHLen],
			"err",
			errDHCPv4InvalidHLen,
		)

		return empty, fmt.Errorf("%w: %d", errDHCPv4InvalidHLen, packet[dhcpv4OffHLen])
	}

	cookie := dhcpv4MagicCookie()
	if [dhcpv4CookieLen]byte(packet[dhcpv4OffCookie:dhcpv4OffOpts]) != cookie {
		return empty, errDHCPv4BadMagicCookie
	}

	req := DHCPv4Request{
		HType:       packet[dhcpv4OffHType],
		HLen:        packet[dhcpv4OffHLen],
		XID:         binary.BigEndian.Uint32(packet[dhcpv4OffXID : dhcpv4OffXID+4]),
		Flags:       binary.BigEndian.Uint16(packet[dhcpv4OffFlags : dhcpv4OffFlags+2]),
		CIAddr:      [dhcpv4OptIPv4Len]byte(packet[dhcpv4OffCIAddr : dhcpv4OffCIAddr+4]),
		GIAddr:      [dhcpv4OptIPv4Len]byte(packet[dhcpv4OffGIAddr : dhcpv4OffGIAddr+4]),
		CHAddr:      [dhcpv4MaxHLen]byte(packet[dhcpv4OffCHAddr : dhcpv4OffCHAddr+dhcpv4MaxHLen]),
		MsgType:     0,
		ServerID:    netip.Addr{},
		RequestedIP: netip.Addr{},
	}

	msgType, serverID, reqIP, err := parseDHCPv4Options(packet[dhcpv4OffOpts:])
	if err != nil {
		return empty, err
	}

	if msgType == 0 {
		return empty, errDHCPv4MissingMsgType
	}

	req.MsgType = msgType
	req.ServerID = serverID
	req.RequestedIP = reqIP

	return req, nil
}

func parseDHCPv4Options(opts []byte) (uint8, netip.Addr, netip.Addr, error) {
	var msgType uint8
	var serverID netip.Addr
	var reqIP netip.Addr

	idx := 0
	for idx < len(opts) {
		code := opts[idx]
		idx++

		if code == dhcpv4OptPad {
			continue
		}

		if code == dhcpv4OptEnd {
			break
		}

		if idx >= len(opts) {
			slog.Error(
				"DHCPv4 option missing length",
				"option",
				code,
				"err",
				errDHCPv4TruncatedOption,
			)

			return 0, netip.Addr{}, netip.Addr{}, fmt.Errorf(
				"%w: option %d missing length",
				errDHCPv4TruncatedOption,
				code,
			)
		}

		optLen := int(opts[idx])
		idx++

		if idx+optLen > len(opts) {
			slog.Error(
				"DHCPv4 option length exceeds packet",
				"option",
				code,
				"opt_len",
				optLen,
				"err",
				errDHCPv4TruncatedOption,
			)

			return 0, netip.Addr{}, netip.Addr{}, fmt.Errorf(
				"%w: option %d length %d exceeds packet",
				errDHCPv4TruncatedOption,
				code,
				optLen,
			)
		}

		val := opts[idx : idx+optLen]
		idx += optLen

		switch code {
		case dhcpv4OptMsgType:
			if optLen == dhcpv4OptByteLen {
				msgType = val[0]
			}
		case dhcpv4OptServerID:
			if optLen == dhcpv4OptIPv4Len {
				serverID = netip.AddrFrom4([dhcpv4OptIPv4Len]byte(val))
			}
		case dhcpv4OptReqIP:
			if optLen == dhcpv4OptIPv4Len {
				reqIP = netip.AddrFrom4([dhcpv4OptIPv4Len]byte(val))
			}
		}
	}

	return msgType, serverID, reqIP, nil
}

// BuildDHCPv4Reply encodes a DHCPOFFER for
// DHCPDISCOVER or a DHCPACK for DHCPREQUEST.
// The boolean result is false when req should
// be ignored (for example, a non-discover/request
// message or a request targeting another server).
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	handleDHCPv4Packet (dhcpv4_linux.go)
//
// What it does:
//  1. Validates spec and selects DHCPOFFER or
//     DHCPACK based on req.MsgType.
//  2. Populates BOOTP header fields and options
//     53, 54, 51, 1, 3, and 255.
//  3. Pads the reply to the 300-byte BOOTP
//     minimum size.
//
// Example:
//
//	BuildDHCPv4Reply on a DHCPDISCOVER returns a
//	300-byte DHCPOFFER advertising ClientIP.
func BuildDHCPv4Reply(
	req DHCPv4Request,
	spec runner.DHCPv4ServerSpec,
) ([]byte, bool, error) {
	if err := ValidateDHCPv4ServerSpec(spec); err != nil {
		slog.Error("invalid DHCPv4 server spec", "err", err)

		return nil, false, err
	}

	var replyType uint8

	switch req.MsgType {
	case DHCPv4MsgDiscover:
		replyType = DHCPv4MsgOffer
	case DHCPv4MsgRequest:
		if req.ServerID.IsValid() && req.ServerID != spec.ServerIP {
			return nil, false, nil
		}

		if dhcpv4RequestMismatchesClientIP(req, spec.ClientIP) {
			return buildDHCPv4Nak(req, spec.ServerIP), true, nil
		}

		replyType = DHCPv4MsgAck
	default:
		return nil, false, nil
	}

	htype := req.HType
	if htype == 0 {
		htype = dhcpv4DefaultHT
	}

	hlen := req.HLen
	if hlen == 0 {
		hlen = dhcpv4DefaultHLen
	}

	buf := make([]byte, dhcpv4MinFrameLen, dhcpv4MinReplyLen)
	buf[dhcpv4OffOp] = dhcpv4BootReply
	buf[dhcpv4OffHType] = htype
	buf[dhcpv4OffHLen] = hlen
	binary.BigEndian.PutUint32(buf[dhcpv4OffXID:dhcpv4OffXID+4], req.XID)
	binary.BigEndian.PutUint16(buf[dhcpv4OffFlags:dhcpv4OffFlags+2], req.Flags)

	clientIP := spec.ClientIP.As4()
	serverIP := spec.ServerIP.As4()
	routerIP := spec.RouterIP.As4()
	mask := net.CIDRMask(spec.PrefixLen, dhcpv4IPv4Bits)
	leaseSec := min(max(int64(spec.LeaseDuration/time.Second), 0), math.MaxUint32)
	leaseSeconds := uint32(leaseSec)

	copy(buf[dhcpv4OffYIAddr:dhcpv4OffYIAddr+4], clientIP[:])
	copy(buf[dhcpv4OffSIAddr:dhcpv4OffSIAddr+4], serverIP[:])
	copy(buf[dhcpv4OffGIAddr:dhcpv4OffGIAddr+4], req.GIAddr[:])
	copy(buf[dhcpv4OffCHAddr:dhcpv4OffCHAddr+dhcpv4MaxHLen], req.CHAddr[:])

	cookie := dhcpv4MagicCookie()
	copy(buf[dhcpv4OffCookie:dhcpv4OffOpts], cookie[:])

	buf = append(buf, dhcpv4OptMsgType, dhcpv4OptByteLen, replyType)
	buf = append(buf, dhcpv4OptServerID, dhcpv4OptIPv4Len)
	buf = append(buf, serverIP[:]...)
	buf = append(buf, dhcpv4OptLeaseTime, dhcpv4OptU32Len)
	buf = binary.BigEndian.AppendUint32(buf, leaseSeconds)
	buf = append(buf, dhcpv4OptSubnet, dhcpv4OptIPv4Len)
	buf = append(buf, mask...)
	buf = append(buf, dhcpv4OptRouter, dhcpv4OptIPv4Len)
	buf = append(buf, routerIP[:]...)
	buf = append(buf, dhcpv4OptEnd)

	if len(buf) < dhcpv4MinReplyLen {
		pad := make([]byte, dhcpv4MinReplyLen-len(buf))
		buf = append(buf, pad...)
	}

	return buf, true, nil
}

func dhcpv4RequestMismatchesClientIP(req DHCPv4Request, wantIP netip.Addr) bool {
	zeroCI := [dhcpv4OptIPv4Len]byte{}
	if req.CIAddr != zeroCI && netip.AddrFrom4(req.CIAddr) != wantIP {
		return true
	}

	if req.RequestedIP.IsValid() && req.RequestedIP != wantIP {
		return true
	}

	return false
}

func buildDHCPv4Nak(req DHCPv4Request, serverAddr netip.Addr) []byte {
	htype := req.HType
	if htype == 0 {
		htype = dhcpv4DefaultHT
	}

	hlen := req.HLen
	if hlen == 0 {
		hlen = dhcpv4DefaultHLen
	}

	buf := make([]byte, dhcpv4MinFrameLen, dhcpv4MinReplyLen)
	buf[dhcpv4OffOp] = dhcpv4BootReply
	buf[dhcpv4OffHType] = htype
	buf[dhcpv4OffHLen] = hlen
	binary.BigEndian.PutUint32(buf[dhcpv4OffXID:dhcpv4OffXID+4], req.XID)
	binary.BigEndian.PutUint16(buf[dhcpv4OffFlags:dhcpv4OffFlags+2], req.Flags)
	copy(buf[dhcpv4OffGIAddr:dhcpv4OffGIAddr+4], req.GIAddr[:])
	copy(buf[dhcpv4OffCHAddr:dhcpv4OffCHAddr+dhcpv4MaxHLen], req.CHAddr[:])

	cookie := dhcpv4MagicCookie()
	copy(buf[dhcpv4OffCookie:dhcpv4OffOpts], cookie[:])

	serverIP := serverAddr.As4()
	buf = append(buf, dhcpv4OptMsgType, dhcpv4OptByteLen, DHCPv4MsgNak)
	buf = append(buf, dhcpv4OptServerID, dhcpv4OptIPv4Len)
	buf = append(buf, serverIP[:]...)
	buf = append(buf, dhcpv4OptEnd)

	if len(buf) < dhcpv4MinReplyLen {
		pad := make([]byte, dhcpv4MinReplyLen-len(buf))
		buf = append(buf, pad...)
	}

	return buf
}

// DHCPv4ReplyDest chooses the destination IPv4
// address for a DHCPv4 reply per RFC 2131
// Section 4.1: unicast to ciaddr when set and
// the broadcast flag is clear, otherwise
// limited broadcast 255.255.255.255.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	handleDHCPv4Packet (dhcpv4_linux.go)
//
// What it does:
//  1. Returns ciaddr when non-zero and broadcast
//     flag 0x8000 is unset.
//  2. Returns 255.255.255.255 otherwise.
//
// Example:
//
//	A DHCPDISCOVER with zero ciaddr routes its
//	DHCPOFFER to 255.255.255.255.
func DHCPv4ReplyDest(req DHCPv4Request) net.IP {
	zeroCI := [dhcpv4OptIPv4Len]byte{}
	if req.CIAddr != zeroCI && (req.Flags&dhcpv4FlagBcast) == 0 {
		ipCopy := make(net.IP, dhcpv4OptIPv4Len)
		copy(ipCopy, req.CIAddr[:])

		return ipCopy
	}

	return net.IPv4bcast
}
