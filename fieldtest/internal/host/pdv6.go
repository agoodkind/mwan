package host

// Pure-Go RFC 8415 DHCPv6-PD wire encoding and decoding helpers shared between
// Linux runtime code and cross-platform unit tests.
//
// Example:
//
//	ParseDHCPv6Request decodes a DHCPv6 SOLICIT or RENEW frame carrying IA_PD
//	and BuildDHCPv6Reply encodes an ADVERTISE or REPLY delegating a /48 prefix
//	and withdrawing any superseded prefix with lifetime 0.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	dhcpv6HeaderLen     = 4
	dhcpv6OptHeaderLen  = 4
	dhcpv6IAPDHeaderLen = 12
	dhcpv6IAPrefixLen   = 25
	dhcpv6MaxPrefixBits = 64
	dhcpv6MaxPrefixLen  = 128
	dhcpv6ReplyBufCap   = 128
	dhcpv6MaxPreference = 255
	dhcpv6IPv6AddrBytes = 16

	dhcpv6OptClientID   uint16 = 1
	dhcpv6OptServerID   uint16 = 2
	dhcpv6OptPreference uint16 = 7
	dhcpv6OptIAPD       uint16 = 25
	dhcpv6OptIAPrefix   uint16 = 26

	// DHCPv6MsgSolicit is RFC 8415 message type 1 (SOLICIT).
	DHCPv6MsgSolicit uint8 = 1
	// DHCPv6MsgAdvertise is RFC 8415 message type 2 (ADVERTISE).
	DHCPv6MsgAdvertise uint8 = 2
	// DHCPv6MsgRequest is RFC 8415 message type 3 (REQUEST).
	DHCPv6MsgRequest uint8 = 3
	// DHCPv6MsgRenew is RFC 8415 message type 5 (RENEW).
	DHCPv6MsgRenew uint8 = 5
	// DHCPv6MsgRebind is RFC 8415 message type 6 (REBIND).
	DHCPv6MsgRebind uint8 = 6
	// DHCPv6MsgReply is RFC 8415 message type 7 (REPLY).
	DHCPv6MsgReply uint8 = 7
)

var (
	errDHCPv6PacketTooShort     = errors.New("DHCPv6 packet shorter than 4-byte header")
	errDHCPv6TruncatedOption    = errors.New("DHCPv6 packet contains truncated option")
	errDHCPv6MissingClientID    = errors.New("DHCPv6 packet missing Client Identifier option")
	errDHCPv6SpecMissingLink    = errors.New("DHCPv6 server requires non-empty Link")
	errDHCPv6SpecMissingDUID    = errors.New("DHCPv6 server requires non-empty ServerDUID")
	errDHCPv6SpecInvalidPrefix  = errors.New("DHCPv6 server requires IPv6 prefix <= /64")
	errDHCPv6SpecInvalidTimers  = errors.New("DHCPv6 server requires 0 < T1 < T2 < ValidLifetime")
	errDHCPv6SpecInvalidPrefLT  = errors.New("DHCPv6 server requires 0 < Preferred <= Valid")
	errDHCPv6InvalidIAPDOption  = errors.New("DHCPv6 IA_PD option shorter than 12 bytes")
	errDHCPv6InvalidPrefixBytes = errors.New("DHCPv6 IA_PREFIX option shorter than 25 bytes")
)

// DHCPv6Request holds decoded fields from an
// incoming RFC 8415 client message.
type DHCPv6Request struct {
	MsgType  uint8
	TxID     [3]byte
	ClientID []byte
	ServerID []byte
	HasIAPD  bool
	IAID     uint32
	Prefixes []netip.Prefix
}

// ValidateDHCPv6ServerSpec checks that spec
// provides a link name, server DUID, IPv6 prefix
// <= /64, and ordered positive timers.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	StartDHCPv6Server (pdv6_linux.go)
//	BuildDHCPv6Reply (pdv6.go)
//
// What it does:
//  1. Verifies Link and ServerDUID are non-empty.
//  2. Verifies DelegatedPrefix is a valid IPv6
//     prefix with length <= 64.
//  3. Verifies 0 < T1 < T2 < ValidLifetime and
//     0 < PreferredLifetime <= ValidLifetime.
//
// Example:
//
//	A spec delegating 2001:db8:10::/48 with T1=6s,
//	T2=10s, Preferred=16s, Valid=20s passes.
func ValidateDHCPv6ServerSpec(spec runner.DHCPv6ServerSpec) error {
	if spec.Link == "" {
		return errDHCPv6SpecMissingLink
	}

	if len(spec.ServerDUID) == 0 {
		return errDHCPv6SpecMissingDUID
	}

	if !spec.DelegatedPrefix.IsValid() || !spec.DelegatedPrefix.Addr().Is6() ||
		spec.DelegatedPrefix.Addr().Is4In6() ||
		spec.DelegatedPrefix.Bits() > dhcpv6MaxPrefixBits {
		slog.Error(
			"invalid DHCPv6 delegated prefix",
			"prefix",
			spec.DelegatedPrefix.String(),
			"err",
			errDHCPv6SpecInvalidPrefix,
		)

		return fmt.Errorf("%w: %s", errDHCPv6SpecInvalidPrefix, spec.DelegatedPrefix)
	}

	t1Sec := int64(spec.T1 / time.Second)
	t2Sec := int64(spec.T2 / time.Second)
	prefSec := int64(spec.PreferredLifetime / time.Second)
	validSec := int64(spec.ValidLifetime / time.Second)

	if t1Sec < 1 || t2Sec <= t1Sec || validSec <= t2Sec || validSec > math.MaxUint32 {
		slog.Error(
			"invalid DHCPv6 timers",
			"t1",
			spec.T1,
			"t2",
			spec.T2,
			"valid",
			spec.ValidLifetime,
			"err",
			errDHCPv6SpecInvalidTimers,
		)

		return fmt.Errorf(
			"%w: t1=%s t2=%s valid=%s",
			errDHCPv6SpecInvalidTimers,
			spec.T1,
			spec.T2,
			spec.ValidLifetime,
		)
	}

	if prefSec < 1 || prefSec > validSec {
		slog.Error(
			"invalid DHCPv6 preferred lifetime",
			"preferred",
			spec.PreferredLifetime,
			"valid",
			spec.ValidLifetime,
			"err",
			errDHCPv6SpecInvalidPrefLT,
		)

		return fmt.Errorf(
			"%w: preferred=%s valid=%s",
			errDHCPv6SpecInvalidPrefLT,
			spec.PreferredLifetime,
			spec.ValidLifetime,
		)
	}

	return nil
}

// ParseDHCPv6Request decodes an RFC 8415 client
// datagram and extracts ClientID, ServerID, and
// any IA_PD option with its nested IA_PREFIX
// sub-options.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	handleDHCPv6Packet (pdv6_linux.go)
//
// What it does:
//  1. Verifies the 4-byte message header and
//     extracts MsgType and 3-byte TxID.
//  2. Parses top-level TLV options and nested
//     IA_PREFIX entries inside IA_PD.
//
// Example:
//
//	Decoding a DHCPv6 RENEW returns MsgType 5,
//	the client DUID, IAID, and currently held
//	prefixes.
func ParseDHCPv6Request(packet []byte) (DHCPv6Request, error) {
	var empty DHCPv6Request
	if len(packet) < dhcpv6HeaderLen {
		slog.Error("DHCPv6 packet too short", "bytes", len(packet), "err", errDHCPv6PacketTooShort)

		return empty, fmt.Errorf("%w: got %d bytes", errDHCPv6PacketTooShort, len(packet))
	}

	req := DHCPv6Request{
		MsgType:  packet[0],
		TxID:     [3]byte(packet[1:dhcpv6HeaderLen]),
		ClientID: nil,
		ServerID: nil,
		HasIAPD:  false,
		IAID:     0,
		Prefixes: nil,
	}

	idx := dhcpv6HeaderLen
	for idx < len(packet) {
		if idx+dhcpv6OptHeaderLen > len(packet) {
			return empty, fmt.Errorf("%w: offset %d", errDHCPv6TruncatedOption, idx)
		}

		code := binary.BigEndian.Uint16(packet[idx : idx+2])
		optLen := int(binary.BigEndian.Uint16(packet[idx+2 : idx+4]))
		idx += dhcpv6OptHeaderLen

		if idx+optLen > len(packet) {
			return empty, fmt.Errorf(
				"%w: option %d length %d exceeds packet",
				errDHCPv6TruncatedOption,
				code,
				optLen,
			)
		}

		val := packet[idx : idx+optLen]
		idx += optLen

		switch code {
		case dhcpv6OptClientID:
			req.ClientID = append([]byte(nil), val...)
		case dhcpv6OptServerID:
			req.ServerID = append([]byte(nil), val...)
		case dhcpv6OptIAPD:
			iaid, prefixes, err := parseDHCPv6IAPD(val)
			if err != nil {
				return empty, err
			}

			req.HasIAPD = true
			req.IAID = iaid
			req.Prefixes = prefixes
		}
	}

	if len(req.ClientID) == 0 {
		return empty, errDHCPv6MissingClientID
	}

	return req, nil
}

func parseDHCPv6IAPD(data []byte) (uint32, []netip.Prefix, error) {
	if len(data) < dhcpv6IAPDHeaderLen {
		slog.Error(
			"DHCPv6 IA_PD option too short",
			"bytes",
			len(data),
			"err",
			errDHCPv6InvalidIAPDOption,
		)

		return 0, nil, fmt.Errorf("%w: got %d bytes", errDHCPv6InvalidIAPDOption, len(data))
	}

	iaid := binary.BigEndian.Uint32(data[0:4])
	var prefixes []netip.Prefix

	idx := dhcpv6IAPDHeaderLen
	for idx < len(data) {
		if idx+dhcpv6OptHeaderLen > len(data) {
			slog.Error(
				"DHCPv6 IA_PD sub-option truncated",
				"offset",
				idx,
				"err",
				errDHCPv6TruncatedOption,
			)

			return 0, nil, fmt.Errorf(
				"%w: IA_PD sub-option offset %d",
				errDHCPv6TruncatedOption,
				idx,
			)
		}

		subCode := binary.BigEndian.Uint16(data[idx : idx+2])
		subLen := int(binary.BigEndian.Uint16(data[idx+2 : idx+4]))
		idx += dhcpv6OptHeaderLen

		if idx+subLen > len(data) {
			slog.Error(
				"DHCPv6 IA_PD sub-option exceeds buffer",
				"sub_code",
				subCode,
				"sub_len",
				subLen,
				"err",
				errDHCPv6TruncatedOption,
			)

			return 0, nil, fmt.Errorf(
				"%w: IA_PD sub-option %d length %d",
				errDHCPv6TruncatedOption,
				subCode,
				subLen,
			)
		}

		subVal := data[idx : idx+subLen]
		idx += subLen

		if subCode != dhcpv6OptIAPrefix {
			continue
		}

		if len(subVal) < dhcpv6IAPrefixLen {
			slog.Error(
				"DHCPv6 IA_PREFIX option too short",
				"bytes",
				len(subVal),
				"err",
				errDHCPv6InvalidPrefixBytes,
			)

			return 0, nil, fmt.Errorf("%w: got %d bytes", errDHCPv6InvalidPrefixBytes, len(subVal))
		}

		prefixLen := int(subVal[8])
		addr := netip.AddrFrom16([dhcpv6IPv6AddrBytes]byte(subVal[9:25]))
		if prefixLen >= 0 && prefixLen <= dhcpv6MaxPrefixLen {
			prefixes = append(prefixes, netip.PrefixFrom(addr, prefixLen).Masked())
		}
	}

	return iaid, prefixes, nil
}

// BuildDHCPv6Reply encodes an ADVERTISE for
// SOLICIT or a REPLY for REQUEST, RENEW, and
// REBIND. During RENEW or REBIND, any prefix
// presented by the client that differs from
// spec.DelegatedPrefix is returned alongside the
// new prefix with preferred and valid lifetimes
// set to 0 so the client withdraws it immediately.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	handleDHCPv6Packet (pdv6_linux.go)
//
// What it does:
//  1. Validates spec and selects ADVERTISE or
//     REPLY based on req.MsgType.
//  2. Ignores requests lacking IA_PD or targeting
//     a different server DUID.
//  3. Encodes ClientID, ServerID, Preference 255
//     (on ADVERTISE), and IA_PD with IA_PREFIX.
//
// Example:
//
//	BuildDHCPv6Reply on a RENEW carrying
//	2001:db8:10::/48 after rotating to
//	2001:db8:11::/48 returns REPLY with :11::/48
//	active and :10::/48 lifetime 0.
func BuildDHCPv6Reply(
	req DHCPv6Request,
	spec runner.DHCPv6ServerSpec,
) ([]byte, bool, error) {
	if err := ValidateDHCPv6ServerSpec(spec); err != nil {
		slog.Error("invalid DHCPv6 server spec", "err", err)

		return nil, false, err
	}

	if !req.HasIAPD {
		return nil, false, nil
	}

	var replyType uint8

	switch req.MsgType {
	case DHCPv6MsgSolicit:
		replyType = DHCPv6MsgAdvertise
	case DHCPv6MsgRequest, DHCPv6MsgRenew:
		if len(req.ServerID) > 0 && !bytes.Equal(req.ServerID, spec.ServerDUID) {
			return nil, false, nil
		}

		replyType = DHCPv6MsgReply
	case DHCPv6MsgRebind:
		replyType = DHCPv6MsgReply
	default:
		return nil, false, nil
	}

	buf := make([]byte, 0, dhcpv6ReplyBufCap)
	buf = append(buf, replyType, req.TxID[0], req.TxID[1], req.TxID[2])
	buf = appendDHCPv6Option(buf, dhcpv6OptClientID, req.ClientID)
	buf = appendDHCPv6Option(buf, dhcpv6OptServerID, spec.ServerDUID)

	if replyType == DHCPv6MsgAdvertise {
		buf = appendDHCPv6Option(buf, dhcpv6OptPreference, []byte{dhcpv6MaxPreference})
	}

	iapdPayload := buildDHCPv6IAPDPayload(req, spec)
	buf = appendDHCPv6Option(buf, dhcpv6OptIAPD, iapdPayload)

	return buf, true, nil
}

func buildDHCPv6IAPDPayload(req DHCPv6Request, spec runner.DHCPv6ServerSpec) []byte {
	t1Sec := uint32(min(max(int64(spec.T1/time.Second), 0), math.MaxUint32))
	t2Sec := uint32(min(max(int64(spec.T2/time.Second), 0), math.MaxUint32))
	prefSec := uint32(min(max(int64(spec.PreferredLifetime/time.Second), 0), math.MaxUint32))
	validSec := uint32(min(max(int64(spec.ValidLifetime/time.Second), 0), math.MaxUint32))

	payload := make([]byte, 0, dhcpv6IAPDHeaderLen+dhcpv6OptHeaderLen+dhcpv6IAPrefixLen)
	payload = binary.BigEndian.AppendUint32(payload, req.IAID)
	payload = binary.BigEndian.AppendUint32(payload, t1Sec)
	payload = binary.BigEndian.AppendUint32(payload, t2Sec)

	activePrefix := spec.DelegatedPrefix.Masked()
	payload = appendDHCPv6Option(
		payload,
		dhcpv6OptIAPrefix,
		encodeDHCPv6IAPrefix(activePrefix, prefSec, validSec),
	)

	if req.MsgType == DHCPv6MsgRenew || req.MsgType == DHCPv6MsgRebind {
		for _, oldPrefix := range req.Prefixes {
			masked := oldPrefix.Masked()
			if masked == activePrefix {
				continue
			}

			payload = appendDHCPv6Option(
				payload,
				dhcpv6OptIAPrefix,
				encodeDHCPv6IAPrefix(masked, 0, 0),
			)
		}
	}

	return payload
}

func encodeDHCPv6IAPrefix(prefix netip.Prefix, preferredSec uint32, validSec uint32) []byte {
	buf := make([]byte, 0, dhcpv6IAPrefixLen)
	buf = binary.BigEndian.AppendUint32(buf, preferredSec)
	buf = binary.BigEndian.AppendUint32(buf, validSec)
	bits := min(max(prefix.Bits(), 0), dhcpv6MaxPrefixLen)
	buf = append(buf, uint8(bits))
	addr := prefix.Masked().Addr().As16()
	buf = append(buf, addr[:]...)

	return buf
}

func appendDHCPv6Option(dst []byte, code uint16, value []byte) []byte {
	optLen := min(len(value), math.MaxUint16)
	dst = binary.BigEndian.AppendUint16(dst, code)
	dst = binary.BigEndian.AppendUint16(dst, uint16(optLen))
	dst = append(dst, value[:optLen]...)

	return dst
}
