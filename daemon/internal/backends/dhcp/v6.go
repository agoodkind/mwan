package dhcp

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
	"github.com/insomniacslk/dhcp/iana"
	coredhcp "goodkind.io/mwan/core/dhcp"
)

const (
	ipv6AddressBits     = 128
	dhcpv6SolMaxRTBytes = 4
)

// Opener6 implements core/dhcp.DHCPv6Opener using
// github.com/insomniacslk/dhcp/dhcpv6/nclient6.
type Opener6 struct{}

// NewOpener6 returns a core/dhcp.DHCPv6Opener backed by nclient6.
//
// Callstack: start > runtime > [backends/dhcp] > nclient6
//
// Called by:
//
//	Daemon runtime StartDHCPv6 wiring and netns tests.
//
// What it does:
//  1. Wraps Opener6.Open in a core/dhcp.DHCPv6Opener closure.
//
// Example:
//
//	Opening enwan0 creates a live nclient6 transport for DHCPv6 exchanges.
func NewOpener6() coredhcp.DHCPv6Opener {
	var opener Opener6

	return func(iface string, timeout time.Duration) (coredhcp.DHCPv6Transport, error) {
		return opener.Open(iface, timeout)
	}
}

// Open creates a Transport6 bound to iface with the
// specified transport-level timeout.
//
// Callstack: dhcpv6 > [backends/dhcp] > nclient6
//
// Called by:
//
//	DHCPv6 session loops during recovery and renewal.
//
// What it does:
//  1. Calls nclient6.New with WithRetry(1) and
//     WithTimeout(timeout).
//
// Example:
//
//	Opens a raw UDPv6 port 546 socket on enwan0.
func (Opener6) Open(iface string, timeout time.Duration) (*Transport6, error) {
	client, err := nclient6.New(iface, nclient6.WithRetry(1), nclient6.WithTimeout(timeout))
	if err != nil {
		slog.Warn("dhcpv6: open nclient6 failed", "iface", iface, "err", err)

		return nil, fmt.Errorf("nclient6.New(%q): %w", iface, err)
	}

	return &Transport6{client: client}, nil
}

// Transport6 wraps an nclient6.Client to satisfy
// core/dhcp.DHCPv6Transport.
type Transport6 struct {
	client *nclient6.Client
}

// SendAndRead encodes msg, sends it via nclient6,
// and decodes the first reply accepted by match.
//
// Callstack: dhcpv6 > [backends/dhcp] > nclient6
//
// Called by:
//
//	core/dhcp DHCPv6 exchange loops.
//
// What it does:
//  1. Encodes msg into a wire *dhcpv6.Message.
//  2. Adapts match to nclient6.Matcher and decodes
//     the matching reply into core/dhcp.DHCPv6Message.
//
// Example:
//
//	Sends Solicit and returns the highest-preference
//	Advertise decoded as a wire-independent struct.
func (t *Transport6) SendAndRead(
	ctx context.Context,
	msg coredhcp.DHCPv6Message,
	match func(coredhcp.DHCPv6Message) bool,
) (coredhcp.DHCPv6Message, error) {
	wire, err := encodeDHCPv6(msg)
	if err != nil {
		return coredhcp.DHCPv6Message{}, err
	}

	var matcher nclient6.Matcher
	if match != nil {
		matcher = func(candidate *dhcpv6.Message) bool {
			return match(decodeDHCPv6(candidate))
		}
	}

	response, err := t.client.SendAndRead(ctx, t.client.RemoteAddr(), wire, matcher)
	if err != nil {
		slog.WarnContext(ctx, "dhcpv6: send and read failed", "err", err)

		return coredhcp.DHCPv6Message{}, fmt.Errorf("dhcpv6 send and read: %w", err)
	}

	return decodeDHCPv6(response), nil
}

// Close closes the underlying nclient6.Client.
//
// Callstack: dhcpv6 > [backends/dhcp] > nclient6
//
// Called by:
//
//	DHCPv6 session teardown.
//
// What it does:
//  1. Delegates directly to nclient6.Close.
//
// Example:
//
//	Releases the DHCPv6 UDP socket on shutdown.
func (t *Transport6) Close() error {
	if err := t.client.Close(); err != nil {
		slog.Warn("dhcpv6: close transport failed", "err", err)

		return fmt.Errorf("close DHCPv6 transport: %w", err)
	}

	return nil
}

// ValidateDUID verifies raw is a valid RFC 8415
// DHCPv6 DUID wire encoding.
//
// Callstack: dhcpv6 > [backends/dhcp] > duid
//
// Called by:
//
//	DHCPv6 startup validation.
//
// What it does:
//  1. Delegates to dhcpv6.DUIDFromBytes.
//
// Example:
//
//	Rejects truncated DUID bytes before starting
//	network exchanges.
func ValidateDUID(raw []byte) error {
	if _, err := dhcpv6.DUIDFromBytes(raw); err != nil {
		slog.Warn("dhcpv6: invalid DUID", "err", err)

		return fmt.Errorf("DHCPv6 DUID: %w", err)
	}

	return nil
}

// GenerateTransactionID returns a random 3-byte
// RFC 8415 transaction ID.
//
// Callstack: dhcpv6 > [backends/dhcp] > xid
//
// Called by:
//
//	DHCPv6 exchange builders.
//
// What it does:
//  1. Calls dhcpv6.GenerateTransactionID and copies
//     the 3-byte result.
//
// Example:
//
//	Assigns one unique transaction ID across all
//	retransmissions of a Solicit exchange.
func GenerateTransactionID() ([3]byte, error) {
	xid, err := dhcpv6.GenerateTransactionID()
	if err != nil {
		slog.Warn("dhcpv6: generate transaction ID failed", "err", err)

		return [3]byte{}, fmt.Errorf("generate DHCPv6 transaction ID: %w", err)
	}

	return [3]byte(xid), nil
}

func encodeDHCPv6(msg coredhcp.DHCPv6Message) (*dhcpv6.Message, error) {
	wire := &dhcpv6.Message{
		MessageType:   toWireDHCPv6Type(msg.MessageType),
		TransactionID: dhcpv6.TransactionID(msg.TransactionID),
		Options:       dhcpv6.MessageOptions{Options: dhcpv6.Options{}},
	}
	if len(msg.ClientID) > 0 {
		duid, err := dhcpv6.DUIDFromBytes(msg.ClientID)
		if err != nil {
			slog.Warn("dhcpv6: decode client DUID failed", "err", err)

			return nil, fmt.Errorf("decode client DUID: %w", err)
		}

		dhcpv6.WithClientID(duid)(wire)
	}

	if len(msg.ServerID) > 0 {
		duid, err := dhcpv6.DUIDFromBytes(msg.ServerID)
		if err != nil {
			slog.Warn("dhcpv6: decode server DUID failed", "err", err)

			return nil, fmt.Errorf("decode server DUID: %w", err)
		}

		dhcpv6.WithServerID(duid)(wire)
	}

	elapsed := min(msg.ElapsedTime, coredhcp.DHCPv6MaxElapsedTime)
	wire.UpdateOption(dhcpv6.OptElapsedTime(elapsed))
	requested := []dhcpv6.OptionCode{dhcpv6.OptionSolMaxRT}
	if msg.UseDNS {
		requested = append(requested, dhcpv6.OptionDNSRecursiveNameServer)
	}

	wire.AddOption(dhcpv6.OptRequestedOption(requested...))

	for _, iapd := range msg.IAPD {
		var iaid [4]byte
		binary.BigEndian.PutUint32(iaid[:], iapd.IAID)

		prefixes := make([]*dhcpv6.OptIAPrefix, 0, len(iapd.Prefixes))
		for _, pref := range iapd.Prefixes {
			if pref.Prefix.IsValid() {
				prefixes = append(
					prefixes,
					&dhcpv6.OptIAPrefix{
						Prefix: &net.IPNet{
							IP:   net.IP(pref.Prefix.Addr().AsSlice()),
							Mask: net.CIDRMask(pref.Prefix.Bits(), ipv6AddressBits),
						},
					},
				)
			}
		}

		dhcpv6.WithIAPD(iaid, prefixes...)(wire)
	}

	for _, ianaOpt := range msg.IANA {
		var iaid [4]byte
		binary.BigEndian.PutUint32(iaid[:], ianaOpt.IAID)
		association := &dhcpv6.OptIANA{IaId: iaid}

		for _, addrOpt := range ianaOpt.Addresses {
			if addrOpt.Address.IsValid() {
				association.Options.Add(&dhcpv6.OptIAAddress{
					IPv6Addr: net.IP(addrOpt.Address.AsSlice()),
				})
			}
		}

		wire.AddOption(association)
	}

	return wire, nil
}

func decodeDHCPv6(wire *dhcpv6.Message) coredhcp.DHCPv6Message {
	if wire == nil {
		var empty coredhcp.DHCPv6Message

		return empty
	}

	var msg coredhcp.DHCPv6Message
	msg.MessageType = fromWireDHCPv6Type(wire.MessageType)
	msg.TransactionID = [3]byte(wire.TransactionID)
	if cid := wire.Options.ClientID(); cid != nil {
		msg.ClientID = cid.ToBytes()
	}

	if sid := wire.Options.ServerID(); sid != nil {
		msg.ServerID = sid.ToBytes()
	}

	if pref := wire.GetOneOption(dhcpv6.OptionPreference); pref != nil {
		data := pref.ToBytes()
		if len(data) == 1 {
			msg.HasPreference = true
			msg.Preference = data[0]
		}
	}

	if status := wire.Options.Status(); status != nil {
		msg.HasStatus = true
		msg.StatusCode = coredhcp.DHCPv6StatusCode(status.StatusCode)
	}

	if solMax := wire.GetOneOption(dhcpv6.OptionSolMaxRT); solMax != nil {
		data := solMax.ToBytes()
		if len(data) == dhcpv6SolMaxRTBytes {
			msg.HasSolMaxRT = true
			msg.SolMaxRT = binary.BigEndian.Uint32(data)
		}
	}

	for _, dnsIP := range wire.Options.DNS() {
		if addr, ok := netip.AddrFromSlice(dnsIP); ok {
			msg.DNS = append(msg.DNS, addr)
		}
	}

	msg.IAPD = decodeDHCPv6IAPD(wire.Options.IAPD())
	msg.IANA = decodeDHCPv6IANA(wire.Options.IANA())

	return msg
}

func decodeDHCPv6IAPD(options []*dhcpv6.OptIAPD) []coredhcp.DHCPv6IAPDOption {
	result := make([]coredhcp.DHCPv6IAPDOption, 0, len(options))
	for _, opt := range options {
		iapd := coredhcp.DHCPv6IAPDOption{
			IAID:       binary.BigEndian.Uint32(opt.IaId[:]),
			T1:         opt.T1,
			T2:         opt.T2,
			HasStatus:  false,
			StatusCode: 0,
			Prefixes:   nil,
		}
		if st := opt.Options.Status(); st != nil {
			iapd.HasStatus = true
			iapd.StatusCode = fromWireStatus(st.StatusCode)
		}

		for _, pref := range opt.Options.Prefixes() {
			if pref.Prefix == nil {
				continue
			}

			parsed, err := netip.ParsePrefix(pref.Prefix.String())
			if err != nil {
				continue
			}

			prefixOpt := coredhcp.DHCPv6PrefixOption{
				Prefix:            parsed.Masked(),
				PreferredLifetime: pref.PreferredLifetime,
				ValidLifetime:     pref.ValidLifetime,
				HasStatus:         false,
				StatusCode:        0,
			}
			if st := pref.Options.Status(); st != nil {
				prefixOpt.HasStatus = true
				prefixOpt.StatusCode = fromWireStatus(st.StatusCode)
			}

			iapd.Prefixes = append(iapd.Prefixes, prefixOpt)
		}

		result = append(result, iapd)
	}

	return result
}

func decodeDHCPv6IANA(options []*dhcpv6.OptIANA) []coredhcp.DHCPv6IANAOption {
	result := make([]coredhcp.DHCPv6IANAOption, 0, len(options))
	for _, opt := range options {
		ianaOpt := coredhcp.DHCPv6IANAOption{
			IAID:       binary.BigEndian.Uint32(opt.IaId[:]),
			T1:         opt.T1,
			T2:         opt.T2,
			HasStatus:  false,
			StatusCode: 0,
			Addresses:  nil,
		}
		if st := opt.Options.Status(); st != nil {
			ianaOpt.HasStatus = true
			ianaOpt.StatusCode = fromWireStatus(st.StatusCode)
		}

		for _, addrOpt := range opt.Options.Addresses() {
			addr, ok := netip.AddrFromSlice(addrOpt.IPv6Addr)
			if !ok {
				continue
			}

			decodedAddr := coredhcp.DHCPv6AddressOption{
				Address:           addr,
				PreferredLifetime: addrOpt.PreferredLifetime,
				ValidLifetime:     addrOpt.ValidLifetime,
				HasStatus:         false,
				StatusCode:        0,
			}
			if st := addrOpt.Options.Status(); st != nil {
				decodedAddr.HasStatus = true
				decodedAddr.StatusCode = fromWireStatus(st.StatusCode)
			}

			ianaOpt.Addresses = append(ianaOpt.Addresses, decodedAddr)
		}

		result = append(result, ianaOpt)
	}

	return result
}

func fromWireStatus(code iana.StatusCode) coredhcp.DHCPv6StatusCode {
	return coredhcp.DHCPv6StatusCode(code)
}

func toWireDHCPv6Type(msgType coredhcp.DHCPv6MessageType) dhcpv6.MessageType {
	switch msgType {
	case coredhcp.DHCPv6MessageSolicit:
		return dhcpv6.MessageTypeSolicit
	case coredhcp.DHCPv6MessageAdvertise:
		return dhcpv6.MessageTypeAdvertise
	case coredhcp.DHCPv6MessageRequest:
		return dhcpv6.MessageTypeRequest
	case coredhcp.DHCPv6MessageConfirm:
		return dhcpv6.MessageTypeConfirm
	case coredhcp.DHCPv6MessageRenew:
		return dhcpv6.MessageTypeRenew
	case coredhcp.DHCPv6MessageRebind:
		return dhcpv6.MessageTypeRebind
	case coredhcp.DHCPv6MessageReply:
		return dhcpv6.MessageTypeReply
	case coredhcp.DHCPv6MessageDecline:
		return dhcpv6.MessageTypeDecline
	case coredhcp.DHCPv6MessageUnknown:
		return dhcpv6.MessageTypeNone
	default:
		return dhcpv6.MessageTypeNone
	}
}

func fromWireDHCPv6Type(msgType dhcpv6.MessageType) coredhcp.DHCPv6MessageType {
	switch msgType {
	case dhcpv6.MessageTypeSolicit:
		return coredhcp.DHCPv6MessageSolicit
	case dhcpv6.MessageTypeAdvertise:
		return coredhcp.DHCPv6MessageAdvertise
	case dhcpv6.MessageTypeRequest:
		return coredhcp.DHCPv6MessageRequest
	case dhcpv6.MessageTypeConfirm:
		return coredhcp.DHCPv6MessageConfirm
	case dhcpv6.MessageTypeRenew:
		return coredhcp.DHCPv6MessageRenew
	case dhcpv6.MessageTypeRebind:
		return coredhcp.DHCPv6MessageRebind
	case dhcpv6.MessageTypeReply:
		return coredhcp.DHCPv6MessageReply
	case dhcpv6.MessageTypeDecline:
		return coredhcp.DHCPv6MessageDecline
	case dhcpv6.MessageTypeNone,
		dhcpv6.MessageTypeRelease,
		dhcpv6.MessageTypeReconfigure,
		dhcpv6.MessageTypeInformationRequest,
		dhcpv6.MessageTypeRelayForward,
		dhcpv6.MessageTypeRelayReply,
		dhcpv6.MessageTypeLeaseQuery,
		dhcpv6.MessageTypeLeaseQueryReply,
		dhcpv6.MessageTypeLeaseQueryDone,
		dhcpv6.MessageTypeLeaseQueryData,
		dhcpv6.MessageTypeDHCPv4Query,
		dhcpv6.MessageTypeDHCPv4Response,
		dhcpv6.MessageTypeAddrRegInform,
		dhcpv6.MessageTypeAddrRegReply:
		return coredhcp.DHCPv6MessageUnknown
	default:
		return coredhcp.DHCPv6MessageUnknown
	}
}
