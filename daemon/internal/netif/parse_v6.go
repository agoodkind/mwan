package netif

// DHCPv6 response parsing validates server replies, preserves omitted
// unexpired prefixes, and surfaces NoBinding for RFC 8415 Request fallback.
//
// Example:
//
//	A Renew Reply updating 2001:db8:1::/56 while omitting unexpired
//	2001:db8:3::/56 keeps both prefixes in the returned DHCPv6PDLease.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

func parseDHCPv6(
	message *dhcpv6.Message,
	config DHCPv6PDConfig,
	expectedServer []byte,
	link *net.Interface,
	previous *DHCPv6PDLease,
) (DHCPv6PDLease, error) {
	server := message.Options.ServerID()
	client := message.Options.ClientID()
	if server == nil || client == nil || !bytes.Equal(client.ToBytes(), config.DUID) {
		return DHCPv6PDLease{}, errDHCPv6ResponseIdentity
	}

	serverBytes := server.ToBytes()
	if len(expectedServer) != 0 && !bytes.Equal(serverBytes, expectedServer) {
		return DHCPv6PDLease{}, errDHCPv6ServerChanged
	}

	if err := checkDHCPv6MessageStatus(message, config.Iface, serverBytes); err != nil {
		return DHCPv6PDLease{}, err
	}

	now := time.Now()
	lease := newDHCPv6LeaseBase(config, link, serverBytes, now)
	lease.DNS = dhcpv6DNS(message, config.UseDNS)

	responded, err := populateDHCPv6Associations(
		message,
		config,
		previous,
		now,
		serverBytes,
		&lease,
	)
	if err != nil {
		return DHCPv6PDLease{}, err
	}

	lease = expireDHCPv6Assignments(lease, now)
	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
		if previous != nil && responded {
			return lease, nil
		}

		return DHCPv6PDLease{}, errDHCPv6NoValidAssociation
	}

	return lease, nil
}

func checkDHCPv6MessageStatus(
	message *dhcpv6.Message,
	iface string,
	serverBytes []byte,
) error {
	status := message.Options.Status()
	if status == nil || status.StatusCode == iana.StatusSuccess {
		return nil
	}

	if status.StatusCode == iana.StatusNoBinding {
		return &dhcpv6NoBindingError{serverID: serverBytes}
	}

	slog.Warn(
		"dhcpv6: server returned error status",
		"iface",
		iface,
		"status",
		status.StatusCode,
		"err",
		errDHCPv6StatusFailure,
	)

	return fmt.Errorf("%w %s", errDHCPv6StatusFailure, status.StatusCode)
}

func newDHCPv6LeaseBase(
	config DHCPv6PDConfig,
	link *net.Interface,
	serverBytes []byte,
	now time.Time,
) DHCPv6PDLease {
	return DHCPv6PDLease{
		LinkName:         link.Name,
		LinkIndex:        link.Index,
		LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
		DUID:             bytes.Clone(config.DUID),
		IAID:             config.IAID,
		IANAIAID:         config.IANAIAID,
		ServerID:         serverBytes,
		AcquiredAt:       now,
		RenewAt:          time.Time{},
		RebindAt:         time.Time{},
		IANARenewAt:      time.Time{},
		IANARebindAt:     time.Time{},
		Prefixes:         nil,
		Addresses:        nil,
		RequestAddress:   config.RequestAddress,
		RequestPrefix:    config.RequestPrefix,
		Hint:             config.Hint,
		WaitForRA:        config.WaitForRA,
		UseDNS:           config.UseDNS,
		DNS:              nil,
	}
}

func populateDHCPv6Associations(
	message *dhcpv6.Message,
	config DHCPv6PDConfig,
	previous *DHCPv6PDLease,
	now time.Time,
	serverBytes []byte,
	lease *DHCPv6PDLease,
) (bool, error) {
	responded := false
	if config.RequestPrefix {
		var err error
		lease.Prefixes, lease.RenewAt, lease.RebindAt, responded, err = parseDHCPv6PrefixAssociation(
			message,
			config.IAID,
			previous,
			now,
		)
		if err != nil {
			if errors.Is(err, errDHCPv6NoBinding) {
				return false, &dhcpv6NoBindingError{serverID: serverBytes}
			}

			return false, err
		}
	}

	if config.RequestAddress {
		var addressResponded bool
		var err error
		lease.Addresses, lease.IANARenewAt, lease.IANARebindAt, addressResponded, err = parseDHCPv6AddressAssociation(
			message,
			config.IANAIAID,
			previous,
			now,
		)
		if err != nil {
			if errors.Is(err, errDHCPv6NoBinding) {
				return false, &dhcpv6NoBindingError{serverID: serverBytes}
			}

			return false, err
		}

		responded = responded || addressResponded
	}

	return responded, nil
}

func parseDHCPv6PrefixAssociation(
	message *dhcpv6.Message,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
) ([]DelegatedPrefix, time.Time, time.Time, bool, error) {
	return parseDHCPv6Association(
		message.Options.IAPD(),
		iaid,
		previous,
		now,
		func(option *dhcpv6.OptIAPD) [4]byte { return option.IaId },
		previousDHCPv6Prefixes,
		readDHCPv6Prefixes,
		func() error { return errDHCPv6DuplicateIAPD },
	)
}

func parseDHCPv6AddressAssociation(
	message *dhcpv6.Message,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
) ([]DelegatedAddress, time.Time, time.Time, bool, error) {
	return parseDHCPv6Association(
		message.Options.IANA(),
		iaid,
		previous,
		now,
		func(option *dhcpv6.OptIANA) [4]byte { return option.IaId },
		previousDHCPv6Addresses,
		readDHCPv6Addresses,
		func() error { return errDHCPv6DuplicateIANA },
	)
}

func previousDHCPv6Prefixes(previous *DHCPv6PDLease) ([]DelegatedPrefix, time.Time, time.Time) {
	return previous.Prefixes, previous.RenewAt, previous.RebindAt
}

func previousDHCPv6Addresses(previous *DHCPv6PDLease) ([]DelegatedAddress, time.Time, time.Time) {
	return previous.Addresses, previous.IANARenewAt, previous.IANARebindAt
}

func readDHCPv6Prefixes(
	option *dhcpv6.OptIAPD,
	previous *DHCPv6PDLease,
	now time.Time,
) (
	[]DelegatedPrefix,
	time.Time,
	time.Time,
	error,
) {
	status := option.Options.Status()
	if status != nil && status.StatusCode == iana.StatusNoBinding {
		return nil, time.Time{}, time.Time{}, errDHCPv6NoBinding
	}

	if !successfulDHCPv6Status(status) {
		return nil, time.Time{}, time.Time{}, nil
	}

	prefixes, shortest := acceptedDHCPv6Prefixes(option, now)
	if previous != nil {
		prefixes, shortest = preserveOmittedDHCPv6Prefixes(
			option,
			previous,
			prefixes,
			shortest,
			now,
		)
	}

	if shortest == 0 {
		return nil, time.Time{}, time.Time{}, nil
	}

	renewAt, rebindAt := dhcpv6Timers(now, option.T1, option.T2, shortest)

	return prefixes, renewAt, rebindAt, nil
}

// preserveOmittedDHCPv6Prefixes keeps existing unexpired prefixes that the
// server neither updated nor explicitly withdrew (valid lifetime 0) in Reply.
func preserveOmittedDHCPv6Prefixes(
	option *dhcpv6.OptIAPD,
	previous *DHCPv6PDLease,
	prefixes []DelegatedPrefix,
	shortest time.Duration,
	now time.Time,
) ([]DelegatedPrefix, time.Duration) {
	mentioned := make(map[netip.Prefix]bool, len(option.Options.Prefixes()))
	for _, value := range option.Options.Prefixes() {
		if value.Prefix == nil {
			continue
		}

		if parsed, err := netip.ParsePrefix(value.Prefix.String()); err == nil {
			mentioned[parsed.Masked()] = true
		}
	}

	for _, existing := range previous.Prefixes {
		if !now.Before(existing.ValidUntil) || mentioned[existing.Prefix.Masked()] {
			continue
		}

		prefixes = append(prefixes, existing)
		remaining := existing.ValidUntil.Sub(now)
		if shortest == 0 || remaining < shortest {
			shortest = remaining
		}
	}

	return prefixes, shortest
}

func readDHCPv6Addresses(
	option *dhcpv6.OptIANA,
	_ *DHCPv6PDLease,
	now time.Time,
) (
	[]DelegatedAddress,
	time.Time,
	time.Time,
	error,
) {
	status := option.Options.Status()
	if status != nil && status.StatusCode == iana.StatusNoBinding {
		return nil, time.Time{}, time.Time{}, errDHCPv6NoBinding
	}

	assignments, renewAt, rebindAt := readDHCPv6Assignments(
		status,
		now,
		option.T1,
		option.T2,
		func() ([]DelegatedAddress, time.Duration) { return acceptedDHCPv6Addresses(option, now) },
	)

	return assignments, renewAt, rebindAt, nil
}

type dhcpv6Assignment interface {
	DelegatedPrefix | DelegatedAddress
}

func parseDHCPv6Association[Option *dhcpv6.OptIAPD | *dhcpv6.OptIANA, Assignment dhcpv6Assignment](
	options []Option,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
	optionIAID func(option Option) [4]byte,
	readPrevious func(lease *DHCPv6PDLease) ([]Assignment, time.Time, time.Time),
	readOption func(option Option, previous *DHCPv6PDLease, now time.Time) (
		[]Assignment,
		time.Time,
		time.Time,
		error,
	),
	duplicateError func() error,
) ([]Assignment, time.Time, time.Time, bool, error) {
	var association Option

	for _, candidate := range options {
		encodedIAID := optionIAID(candidate)
		if binary.BigEndian.Uint32(encodedIAID[:]) != iaid {
			continue
		}

		if association != nil {
			return nil, time.Time{}, time.Time{}, false, duplicateError()
		}

		association = candidate
	}

	if association != nil {
		assignments, renewAt, rebindAt, err := readOption(association, previous, now)
		if err != nil {
			return nil, time.Time{}, time.Time{}, false, err
		}

		return assignments, renewAt, rebindAt, true, nil
	}

	if previous == nil {
		return nil, time.Time{}, time.Time{}, false, nil
	}

	const renewDelay = 30 * time.Second
	assignments, renewAt, rebindAt := readPrevious(previous)
	if minimumRenewAt := now.Add(renewDelay); renewAt.Before(minimumRenewAt) {
		renewAt = minimumRenewAt
	}

	return append([]Assignment(nil), assignments...), renewAt, rebindAt, false, nil
}

func readDHCPv6Assignments[Assignment dhcpv6Assignment](
	status *dhcpv6.OptStatusCode,
	now time.Time,
	renewAfter time.Duration,
	rebindAfter time.Duration,
	accept func() ([]Assignment, time.Duration),
) ([]Assignment, time.Time, time.Time) {
	if !successfulDHCPv6Status(status) {
		return nil, time.Time{}, time.Time{}
	}

	assignments, shortest := accept()
	if shortest == 0 {
		return nil, time.Time{}, time.Time{}
	}

	renewAt, rebindAt := dhcpv6Timers(now, renewAfter, rebindAfter, shortest)

	return assignments, renewAt, rebindAt
}

func successfulDHCPv6Status(status *dhcpv6.OptStatusCode) bool {
	return status == nil || status.StatusCode == iana.StatusSuccess
}

func dhcpv6Timers(
	now time.Time,
	renewAfter time.Duration,
	rebindAfter time.Duration,
	shortest time.Duration,
) (time.Time, time.Time) {
	if renewAfter <= 0 || rebindAfter <= 0 || renewAfter >= rebindAfter ||
		rebindAfter >= shortest {
		renewAfter = shortest / dhcpv6T1Divisor
		rebindAfter = shortest * dhcpv6T2Numerator / dhcpv6T2Denominator
	}

	return now.Add(renewAfter), now.Add(rebindAfter)
}

func acceptedDHCPv6Addresses(
	association *dhcpv6.OptIANA,
	now time.Time,
) ([]DelegatedAddress, time.Duration) {
	var addresses []DelegatedAddress
	shortest := time.Duration(0)

	for _, value := range association.Options.Addresses() {
		if value.PreferredLifetime < 0 || value.ValidLifetime <= 0 ||
			value.PreferredLifetime > value.ValidLifetime {
			continue
		}

		if !successfulDHCPv6Status(value.Options.Status()) {
			continue
		}

		address, ok := netip.AddrFromSlice(value.IPv6Addr)
		if !ok || !address.Is6() || address.Is4In6() || address.IsMulticast() ||
			address.IsUnspecified() ||
			address.IsLinkLocalUnicast() {
			continue
		}

		addresses = append(
			addresses,
			DelegatedAddress{
				Address:        address,
				PreferredUntil: now.Add(value.PreferredLifetime),
				ValidUntil:     now.Add(value.ValidLifetime),
			},
		)
		if shortest == 0 || value.ValidLifetime < shortest {
			shortest = value.ValidLifetime
		}
	}

	return addresses, shortest
}

func acceptedDHCPv6Prefixes(
	association *dhcpv6.OptIAPD,
	now time.Time,
) ([]DelegatedPrefix, time.Duration) {
	var prefixes []DelegatedPrefix
	shortest := time.Duration(0)

	for _, value := range association.Options.Prefixes() {
		if value.Prefix == nil || value.PreferredLifetime < 0 || value.ValidLifetime <= 0 ||
			value.PreferredLifetime > value.ValidLifetime {
			continue
		}

		if status := value.Options.Status(); status != nil &&
			status.StatusCode != iana.StatusSuccess {
			continue
		}

		prefix, err := netip.ParsePrefix(value.Prefix.String())
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() > 64 {
			continue
		}

		prefixes = append(
			prefixes,
			DelegatedPrefix{
				Prefix:         prefix.Masked(),
				PreferredUntil: now.Add(value.PreferredLifetime),
				ValidUntil:     now.Add(value.ValidLifetime),
			},
		)
		if shortest == 0 || value.ValidLifetime < shortest {
			shortest = value.ValidLifetime
		}
	}

	return prefixes, shortest
}

func prefixToIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   net.IP(prefix.Addr().AsSlice()),
		Mask: net.CIDRMask(prefix.Bits(), ipv6AddressBits),
	}
}
