package dhcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/netstate"
)

const (
	// DHCPv6SolicitMaxDelay is RFC 8415 SOL_MAX_DELAY.
	DHCPv6SolicitMaxDelay = time.Second
	// DHCPv6SolicitTimeout is RFC 8415 SOL_TIMEOUT.
	DHCPv6SolicitTimeout = time.Second
	// DHCPv6RequestTimeout is RFC 8415 REQ_TIMEOUT.
	DHCPv6RequestTimeout = time.Second
	// DHCPv6RequestMaxRT is RFC 8415 REQ_MAX_RT.
	DHCPv6RequestMaxRT = 30 * time.Second
	// DHCPv6RequestMaxCount is RFC 8415 REQ_MAX_RC.
	DHCPv6RequestMaxCount = 10
	// DHCPv6ConfirmMaxDelay is RFC 8415 CNF_MAX_DELAY.
	DHCPv6ConfirmMaxDelay = time.Second
	// DHCPv6ConfirmTimeout is RFC 8415 CNF_TIMEOUT.
	DHCPv6ConfirmTimeout = time.Second
	// DHCPv6ConfirmMaxRT is RFC 8415 CNF_MAX_RT.
	DHCPv6ConfirmMaxRT = 4 * time.Second
	// DHCPv6ConfirmMaxDuration is RFC 8415 CNF_MAX_RD.
	DHCPv6ConfirmMaxDuration = 10 * time.Second
	// DHCPv6RenewTimeout is RFC 8415 REN_TIMEOUT.
	DHCPv6RenewTimeout = 10 * time.Second
	// DHCPv6RenewMaxRT is RFC 8415 REN_MAX_RT.
	DHCPv6RenewMaxRT = 600 * time.Second
	// DHCPv6RebindTimeout is RFC 8415 REB_TIMEOUT.
	DHCPv6RebindTimeout = 10 * time.Second
	// DHCPv6RebindMaxRT is RFC 8415 REB_MAX_RT.
	DHCPv6RebindMaxRT = 600 * time.Second
	// DHCPv6DeclineTimeout is RFC 8415 DEC_TIMEOUT.
	DHCPv6DeclineTimeout = time.Second
	// DHCPv6MaxElapsedTime caps elapsed time at
	// 0xffff hundredths of a second.
	DHCPv6MaxElapsedTime = 0xffff * 10 * time.Millisecond
	// DHCPv6TransportTimeout exceeds the largest
	// SOL_MAX_RT a server may advertise.
	DHCPv6TransportTimeout = 48 * time.Hour
	// DHCPv6MaxPreference forces immediate Advertise
	// selection per RFC 8415.
	DHCPv6MaxPreference uint8 = 255

	dhcpv6DeclinesBuffer     = 16
	dhcpv6BackoffFactor      = 2
	dhcpv6MaxRenewBackoff    = 120 * time.Second
	dhcpv6T1Divisor          = 2
	dhcpv6T2Numerator        = 4
	dhcpv6T2Denominator      = 5
	dhcpv6JitterDivisor      = 10
	dhcpv6JitterRangeDivisor = 5
	dhcpv6MinSolMaxRTSec     = 60
	dhcpv6MaxSolMaxRTSec     = 86400
	dhcpv6OmittedRenewDelay  = 30 * time.Second
)

var (
	// ErrDHCPv6ConfigRequired reports missing Iface
	// or DUID in DHCPv6PDConfig.
	ErrDHCPv6ConfigRequired = errors.New("DHCPv6 interface and DUID are required")
	// ErrDHCPv6ResponseIdentity reports a reply with
	// mismatched client or server ID.
	ErrDHCPv6ResponseIdentity = errors.New("DHCPv6 response identity mismatch")
	// ErrDHCPv6ServerChanged reports a reply from an
	// unexpected server DUID.
	ErrDHCPv6ServerChanged = errors.New("DHCPv6 server changed during request")
	// ErrDHCPv6StatusFailure reports a non-success
	// DHCPv6 status code.
	ErrDHCPv6StatusFailure = errors.New("DHCPv6 status")
	// ErrDHCPv6NoValidAssociation reports a reply
	// with zero usable prefixes or addresses.
	ErrDHCPv6NoValidAssociation = errors.New("DHCPv6 response has no valid association")
	// ErrDHCPv6DuplicateIAPD reports multiple IA_PD
	// options with the same IAID.
	ErrDHCPv6DuplicateIAPD = errors.New("duplicate IA_PD")
	// ErrDHCPv6DuplicateIANA reports multiple IA_NA
	// options with the same IAID.
	ErrDHCPv6DuplicateIANA = errors.New("duplicate IA_NA")
	// ErrDHCPv6NoBinding reports RFC 8415 NoBinding.
	ErrDHCPv6NoBinding = errors.New("DHCPv6 server returned NoBinding")
	// ErrDHCPv6ExchangeTimeout reports an exchange
	// ending without a matching reply.
	ErrDHCPv6ExchangeTimeout = errors.New("DHCPv6 exchange ended without a reply")
	// ErrDHCPv6ExchangeInterrupted reports context
	// cancellation during an exchange.
	ErrDHCPv6ExchangeInterrupted = errors.New("DHCPv6 exchange interrupted")
	// ErrDHCPv6ExchangeAbandoned reports lease state
	// ending an exchange early.
	ErrDHCPv6ExchangeAbandoned = errors.New("DHCPv6 exchange ended after a lease change")
	// ErrDHCPv6ExchangeWoken reports a wake signal
	// restarting Solicit scheduling.
	ErrDHCPv6ExchangeWoken = errors.New("DHCPv6 Solicit schedule restarted")
	// ErrDHCPv6RestartRejected reports a rejected
	// cached lease during restart validation.
	ErrDHCPv6RestartRejected = errors.New("DHCPv6 restart assignment rejected")
	// ErrAdvertiseMissingServerID reports an
	// Advertise without a server DUID.
	ErrAdvertiseMissingServerID = errors.New("advertise has no server ID")
)

// DHCPv6NoBindingError wraps ErrDHCPv6NoBinding
// with the responding server's DUID.
type DHCPv6NoBindingError struct {
	ServerID []byte
}

// Error returns the sentinel NoBinding text.
//
// Callstack: dhcpv6 > [DHCPv6NoBindingError] > error
//
// Called by:
//
//	Error formatting and logs.
//
// What it does:
//  1. Returns ErrDHCPv6NoBinding.Error().
//
// Example:
//
//	Logging a NoBinding error prints the standard
//	RFC 8415 NoBinding message.
func (err *DHCPv6NoBindingError) Error() string {
	return ErrDHCPv6NoBinding.Error()
}

// Unwrap exposes ErrDHCPv6NoBinding for [errors.Is].
//
// Callstack: dhcpv6 > [DHCPv6NoBindingError]
//
// Called by:
//
//	[errors.Is] and [errors.As] checks.
//
// What it does:
//  1. Returns ErrDHCPv6NoBinding.
//
// Example:
//
//	[errors.Is](err, ErrDHCPv6NoBinding) returns true.
func (err *DHCPv6NoBindingError) Unwrap() error {
	return ErrDHCPv6NoBinding
}

// AdvertiseSelector collects Advertise messages and
// picks the highest-preference valid candidate.
type AdvertiseSelector struct {
	mu        sync.Mutex
	best      *DHCPv6Message
	bestPref  uint8
	immediate bool
	validate  func(DHCPv6Message) bool
}

// NewAdvertiseSelector constructs a selector using
// validate to filter candidate Advertise messages.
//
// Callstack: dhcpv6 > [AdvertiseSelector] > init
//
// Called by:
//
//	DHCPv6 Solicit exchanges and unit tests.
//
// What it does:
//  1. Stores validate for candidate checks.
//
// Example:
//
//	Solicit ignores Advertise replies that fail
//	prefix parsing before choosing the best server.
func NewAdvertiseSelector(
	validate func(DHCPv6Message) bool,
) *AdvertiseSelector {
	return &AdvertiseSelector{
		mu:        sync.Mutex{},
		best:      nil,
		bestPref:  0,
		immediate: false,
		validate:  validate,
	}
}

// Match evaluates candidate and reports whether the
// exchange should complete immediately.
//
// Callstack: dhcpv6 > [AdvertiseSelector] > match
//
// Called by:
//
//	DHCPv6Transport.SendAndRead matcher callbacks.
//
// What it does:
//  1. Rejects candidates failing validate.
//  2. Keeps the highest preference and returns true
//     when immediate mode is enabled or preference
//     equals DHCPv6MaxPreference.
//
// Example:
//
//	A preference-255 Advertise stops waiting for
//	other servers right away.
func (selector *AdvertiseSelector) Match(candidate DHCPv6Message) bool {
	if selector.validate != nil && !selector.validate(candidate) {
		return false
	}

	preference := uint8(0)
	if candidate.HasPreference {
		preference = candidate.Preference
	}

	selector.mu.Lock()
	defer selector.mu.Unlock()

	copyMsg := candidate
	if selector.immediate || preference == DHCPv6MaxPreference {
		selector.best = &copyMsg
		selector.bestPref = preference

		return true
	}

	if selector.best == nil || preference > selector.bestPref {
		selector.best = &copyMsg
		selector.bestPref = preference
	}

	return false
}

// TakeBest returns the best Advertise received.
//
// Callstack: dhcpv6 > [AdvertiseSelector] > select
//
// Called by:
//
//	Solicit retransmission loops after timeout.
//
// What it does:
//  1. Returns the stored best candidate and true
//     when one matched.
//
// Example:
//
//	After the first RT expires, TakeBest yields the
//	highest-preference Advertise seen so far.
func (selector *AdvertiseSelector) TakeBest() (DHCPv6Message, bool) {
	selector.mu.Lock()
	defer selector.mu.Unlock()
	if selector.best == nil {
		var zero DHCPv6Message

		return zero, false
	}

	return *selector.best, true
}

// EnableImmediate switches the selector to accept
// the next valid Advertise without waiting for RT.
//
// Callstack: dhcpv6 > [AdvertiseSelector] > mode
//
// Called by:
//
//	Solicit loops on transmission 2 and later.
//
// What it does:
//  1. Sets immediate true under selector.mu.
//
// Example:
//
//	RFC 8415 accepts the first valid Advertise once
//	retransmission begins.
func (selector *AdvertiseSelector) EnableImmediate() {
	selector.mu.Lock()
	selector.immediate = true
	selector.mu.Unlock()
}

// ParseDHCPv6Reply validates a decoded DHCPv6 reply,
// preserves omitted unexpired prefixes, and surfaces
// NoBinding for Request fallback.
//
// Callstack: dhcpv6 > [parse] > lease
//
// Called by:
//
//	DHCPv6 acquisition, renewal, restart checks,
//	and unit tests.
//
// Calls:
//   - FilterDHCPv6DNS (dhcpv6.go)
//   - ExpireDHCPv6Assignments (dhcpv6.go)
//
// What it does:
//  1. Verifies client and server DUID identity and
//     checks message status codes.
//  2. Parses matching IA_PD and IA_NA associations,
//     keeps omitted unexpired prefixes on Renew or
//     Rebind, and computes T1/T2 timers.
//
// Example:
//
//	A Renew Reply updating 2001:db8:1::/56 while
//	omitting unexpired 2001:db8:3::/56 keeps both.
func ParseDHCPv6Reply(
	message DHCPv6Message,
	config DHCPv6PDConfig,
	expectedServer []byte,
	link LinkInfo,
	previous *DHCPv6PDLease,
	now time.Time,
) (DHCPv6PDLease, error) {
	if err := validateDHCPv6ReplyHeader(message, config, expectedServer); err != nil {
		return DHCPv6PDLease{}, err
	}

	lease := DHCPv6PDLease{
		LinkName:         link.Name,
		LinkIndex:        link.Index,
		LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
		DUID:             bytes.Clone(config.DUID),
		IAID:             config.IAID,
		IANAIAID:         config.IANAIAID,
		ServerID:         bytes.Clone(message.ServerID),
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
		DNS:              FilterDHCPv6DNS(message.DNS, config.UseDNS),
	}

	responded := false
	if config.RequestPrefix {
		prefixes, renewAt, rebindAt, hasPrefix, err := parsePrefixAssociation(
			message.IAPD,
			config.IAID,
			previous,
			now,
		)
		if err != nil {
			if errors.Is(err, ErrDHCPv6NoBinding) {
				return DHCPv6PDLease{}, &DHCPv6NoBindingError{
					ServerID: bytes.Clone(message.ServerID),
				}
			}

			return DHCPv6PDLease{}, err
		}

		lease.Prefixes = prefixes
		lease.RenewAt = renewAt
		lease.RebindAt = rebindAt
		responded = responded || hasPrefix
	}

	if config.RequestAddress {
		addresses, renewAt, rebindAt, hasAddress, err := parseAddressAssociation(
			message.IANA,
			config.IANAIAID,
			previous,
			now,
		)
		if err != nil {
			if errors.Is(err, ErrDHCPv6NoBinding) {
				return DHCPv6PDLease{}, &DHCPv6NoBindingError{
					ServerID: bytes.Clone(message.ServerID),
				}
			}

			return DHCPv6PDLease{}, err
		}

		lease.Addresses = addresses
		lease.IANARenewAt = renewAt
		lease.IANARebindAt = rebindAt
		responded = responded || hasAddress
	}

	lease = ExpireDHCPv6Assignments(lease, now)
	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
		if previous != nil && responded {
			return lease, nil
		}

		return DHCPv6PDLease{}, ErrDHCPv6NoValidAssociation
	}

	return lease, nil
}

func validateDHCPv6ReplyHeader(
	message DHCPv6Message,
	config DHCPv6PDConfig,
	expectedServer []byte,
) error {
	if len(message.ServerID) == 0 || len(message.ClientID) == 0 ||
		!bytes.Equal(message.ClientID, config.DUID) {
		return ErrDHCPv6ResponseIdentity
	}

	if len(expectedServer) != 0 && !bytes.Equal(message.ServerID, expectedServer) {
		return ErrDHCPv6ServerChanged
	}

	if message.HasStatus && message.StatusCode != DHCPv6StatusSuccess {
		if message.StatusCode == DHCPv6StatusNoBinding {
			return &DHCPv6NoBindingError{ServerID: bytes.Clone(message.ServerID)}
		}

		slog.Warn("dhcpv6: server returned non-success status", "status", message.StatusCode)

		return fmt.Errorf("%w %s", ErrDHCPv6StatusFailure, message.StatusCode)
	}

	return nil
}

// FilterDHCPv6DNS retains valid IPv6 unicast DNS
// servers when enabled is true.
//
// Callstack: dhcpv6 > [rdnss] > filter
//
// Called by:
//
//	ParseDHCPv6Reply (dhcpv6.go)
//
// What it does:
//  1. Returns nil when enabled is false.
//  2. Drops non-IPv6, unspecified, and multicast
//     addresses.
//
// Example:
//
//	An ff02::1 entry is dropped while 2001:4860::8888
//	is kept.
func FilterDHCPv6DNS(servers []netip.Addr, enabled bool) []netip.Addr {
	if !enabled {
		return nil
	}

	filtered := make([]netip.Addr, 0, len(servers))
	for _, address := range servers {
		if address.Is6() && !address.Is4In6() &&
			!address.IsUnspecified() && !address.IsMulticast() {
			filtered = append(filtered, address)
		}
	}

	return filtered
}

// MatchDHCPv6Response builds a matcher checking
// expected message type, client DUID, and optional
// server DUID.
//
// Callstack: dhcpv6 > [exchange] > match
//
// Called by:
//
//	Client6 exchanges and unit tests.
//
// What it does:
//  1. Accepts replies with matching MessageType and
//     ClientID.
//  2. Requires matching ServerID when serverID is
//     non-empty.
//
// Example:
//
//	Rebind passes an empty serverID to accept a
//	Reply from any responding DHCPv6 server.
func MatchDHCPv6Response(
	config DHCPv6PDConfig,
	expected DHCPv6MessageType,
	serverID []byte,
) func(DHCPv6Message) bool {
	return func(response DHCPv6Message) bool {
		if response.MessageType != expected {
			return false
		}

		if len(response.ClientID) == 0 || len(response.ServerID) == 0 ||
			!bytes.Equal(response.ClientID, config.DUID) {
			return false
		}

		return len(serverID) == 0 || bytes.Equal(response.ServerID, serverID)
	}
}

// UpdateDHCPv6SolMaxRT applies an RFC 8415
// SOL_MAX_RT option when within 60..86400 seconds.
//
// Callstack: dhcpv6 > [exchange] > timer
//
// Called by:
//
//	DHCPv6 exchange completion paths.
//
// What it does:
//  1. Ignores absent or out-of-range values.
//  2. Updates solicitMaxRT to the advertised value.
//
// Example:
//
//	A server advertising 3600 seconds updates
//	solicitMaxRT to 1 hour.
func UpdateDHCPv6SolMaxRT(message DHCPv6Message, solicitMaxRT *time.Duration) {
	if !message.HasSolMaxRT || solicitMaxRT == nil {
		return
	}

	if message.SolMaxRT < dhcpv6MinSolMaxRTSec || message.SolMaxRT > dhcpv6MaxSolMaxRTSec {
		return
	}

	*solicitMaxRT = time.Duration(message.SolMaxRT) * time.Second
}

// CompatibleDHCPv6Lease checks whether a saved
// DHCPv6 lease matches config and link and remains
// valid at now.
//
// Callstack: recovery > [dhcpv6] > check
//
// Called by:
//
//	Client6 startup recovery and unit tests.
//
// Calls:
//   - ValidDHCPv6CachedDeadlines (dhcpv6.go)
//   - LatestDHCPv6Validity (dhcpv6.go)
//
// What it does:
//  1. Compares DUID, IAIDs, request flags, hint,
//     link name, and MAC address.
//  2. Rejects future AcquiredAt, invalid deadlines,
//     or already expired leases.
//
// Example:
//
//	A saved lease from a different MAC address
//	returns false before sending Confirm or Rebind.
func CompatibleDHCPv6Lease(
	config DHCPv6PDConfig,
	link LinkInfo,
	cached DHCPv6PDLease,
	now time.Time,
) bool {
	if !bytes.Equal(cached.DUID, config.DUID) ||
		cached.IAID != config.IAID ||
		cached.IANAIAID != config.IANAIAID ||
		cached.RequestAddress != config.RequestAddress ||
		cached.RequestPrefix != config.RequestPrefix ||
		cached.Hint != config.Hint ||
		cached.WaitForRA != config.WaitForRA ||
		cached.UseDNS != config.UseDNS ||
		cached.LinkName != link.Name ||
		!bytes.Equal(cached.LinkHardwareAddr, link.HardwareAddr) {
		return false
	}

	if len(cached.ServerID) == 0 || cached.AcquiredAt.IsZero() ||
		cached.AcquiredAt.After(now) {
		return false
	}

	if !config.RequestPrefix && len(cached.Prefixes) != 0 ||
		!config.RequestAddress && len(cached.Addresses) != 0 {
		return false
	}

	return ValidDHCPv6CachedDeadlines(cached) &&
		now.Before(LatestDHCPv6Validity(cached))
}

// ValidDHCPv6CachedDeadlines validates DNS entries,
// prefix/address lifetimes, and T1 < T2 ordering.
//
// Callstack: recovery > [dhcpv6] > check
//
// Called by:
//
//	CompatibleDHCPv6Lease (dhcpv6.go)
//
// What it does:
//  1. Rejects DNS entries when UseDNS is false or
//     any entry is invalid.
//  2. Checks PreferredUntil <= ValidUntil and
//     RenewAt < RebindAt for active associations.
//
// Example:
//
//	A cached lease with RenewAt after RebindAt
//	returns false.
func ValidDHCPv6CachedDeadlines(cached DHCPv6PDLease) bool {
	if !cached.UseDNS && len(cached.DNS) != 0 {
		return false
	}

	for _, server := range cached.DNS {
		if !server.Is6() || server.IsUnspecified() || server.IsMulticast() {
			return false
		}
	}

	for _, prefix := range cached.Prefixes {
		if !prefix.Prefix.IsValid() || prefix.ValidUntil.IsZero() ||
			prefix.PreferredUntil.After(prefix.ValidUntil) {
			return false
		}
	}

	if len(cached.Prefixes) != 0 &&
		(cached.RenewAt.IsZero() || !cached.RenewAt.Before(cached.RebindAt)) {
		return false
	}

	for _, address := range cached.Addresses {
		if !address.Address.IsValid() || address.ValidUntil.IsZero() ||
			address.PreferredUntil.After(address.ValidUntil) {
			return false
		}
	}

	if len(cached.Addresses) != 0 &&
		(cached.IANARenewAt.IsZero() || !cached.IANARenewAt.Before(cached.IANARebindAt)) {
		return false
	}

	return true
}

// LatestDHCPv6Validity returns the latest ValidUntil
// timestamp across all prefixes and addresses.
//
// Callstack: dhcpv6 > [timers] > validity
//
// Called by:
//
//	CompatibleDHCPv6Lease (dhcpv6.go) and Client6.
//
// What it does:
//  1. Scans Prefixes and Addresses for the maximum
//     ValidUntil timestamp.
//
// Example:
//
//	When a lease holds 1h and 2h prefixes, this
//	returns the 2h ValidUntil timestamp.
func LatestDHCPv6Validity(lease DHCPv6PDLease) time.Time {
	var latest time.Time

	for _, prefix := range lease.Prefixes {
		if prefix.ValidUntil.After(latest) {
			latest = prefix.ValidUntil
		}
	}

	for _, address := range lease.Addresses {
		if address.ValidUntil.After(latest) {
			latest = address.ValidUntil
		}
	}

	return latest
}

// NextDHCPv6Deadline returns the earliest preferred
// or valid deadline strictly after after.
//
// Callstack: dhcpv6 > [timers] > deadline
//
// Called by:
//
//	Client6 renewal and expiry loops.
//
// What it does:
//  1. Scans all prefix and address lifetimes for
//     the smallest timestamp greater than after.
//
// Example:
//
//	Returns the next PreferredUntil so deprecation
//	publishes without polling.
func NextDHCPv6Deadline(lease DHCPv6PDLease, after time.Time) time.Time {
	var next time.Time

	for _, prefix := range lease.Prefixes {
		for _, deadline := range []time.Time{prefix.PreferredUntil, prefix.ValidUntil} {
			if deadline.After(after) && (next.IsZero() || deadline.Before(next)) {
				next = deadline
			}
		}
	}

	for _, address := range lease.Addresses {
		for _, deadline := range []time.Time{address.PreferredUntil, address.ValidUntil} {
			if deadline.After(after) && (next.IsZero() || deadline.Before(next)) {
				next = deadline
			}
		}
	}

	return next
}

// ExpireDHCPv6Assignments removes expired prefixes
// and addresses and clears DNS if none remain.
//
// Callstack: dhcpv6 > [timers] > expire
//
// Called by:
//
//	ParseDHCPv6Reply (dhcpv6.go) and Client6.
//
// What it does:
//  1. Keeps entries that have ValidUntil after now.
//  2. Clears DNS when both slices become empty.
//
// Example:
//
//	Advancing past a prefix's ValidUntil removes it
//	from lease.Prefixes.
func ExpireDHCPv6Assignments(lease DHCPv6PDLease, now time.Time) DHCPv6PDLease {
	prefixes := make([]DelegatedPrefix, 0, len(lease.Prefixes))
	for _, prefix := range lease.Prefixes {
		if now.Before(prefix.ValidUntil) {
			prefixes = append(prefixes, prefix)
		}
	}

	addresses := make([]DelegatedAddress, 0, len(lease.Addresses))
	for _, address := range lease.Addresses {
		if now.Before(address.ValidUntil) {
			addresses = append(addresses, address)
		}
	}

	lease.Prefixes = prefixes
	lease.Addresses = addresses
	if len(prefixes)+len(addresses) == 0 {
		lease.DNS = nil
	}

	return lease
}

// DHCPv6AssociationTimers returns the earliest
// RenewAt and RebindAt across active associations.
//
// Callstack: dhcpv6 > [timers] > renew
//
// Called by:
//
//	Client6 scheduling loops.
//
// What it does:
//  1. Selects the minimum non-zero T1 and T2 across
//     IA_PD and IA_NA.
//
// Example:
//
//	When IA_PD renews at +30m and IA_NA at +10m,
//	this returns +10m as RenewAt.
func DHCPv6AssociationTimers(lease DHCPv6PDLease) (time.Time, time.Time) {
	var renewAt, rebindAt time.Time
	if len(lease.Prefixes) != 0 {
		renewAt, rebindAt = lease.RenewAt, lease.RebindAt
	}

	if len(lease.Addresses) != 0 {
		if renewAt.IsZero() || lease.IANARenewAt.Before(renewAt) {
			renewAt = lease.IANARenewAt
		}

		if rebindAt.IsZero() || lease.IANARebindAt.Before(rebindAt) {
			rebindAt = lease.IANARebindAt
		}
	}

	return renewAt, rebindAt
}

// MergeMissingDHCPv6 copies missing associations,
// server ID, and DNS from replacement into lease.
//
// Callstack: recovery > [dhcpv6] > merge
//
// Called by:
//
//	Client6 missing association recovery.
//
// What it does:
//  1. Preserves existing associations and timers.
//  2. Copies requested missing IA_PD or IA_NA fields
//     plus ServerID and DNS from replacement.
//
// Example:
//
//	A recovered IA_PD keeps its T1/T2 while adding
//	a newly acquired IA_NA address.
func MergeMissingDHCPv6(
	lease *DHCPv6PDLease,
	replacement DHCPv6PDLease,
	missing DHCPv6PDConfig,
) {
	if missing.RequestPrefix {
		lease.Prefixes = replacement.Prefixes
		lease.RenewAt = replacement.RenewAt
		lease.RebindAt = replacement.RebindAt
	}

	if missing.RequestAddress {
		lease.Addresses = replacement.Addresses
		lease.IANARenewAt = replacement.IANARenewAt
		lease.IANARebindAt = replacement.IANARebindAt
	}

	lease.ServerID = bytes.Clone(replacement.ServerID)
	lease.DNS = append([]netip.Addr(nil), replacement.DNS...)
}

// FirstDHCPv6RT computes the initial RFC 8415
// retransmission timeout with positive Solicit RAND.
//
// Callstack: dhcpv6 > [timers] > rt
//
// Called by:
//
//	Retransmission loops and unit tests.
//
// Calls:
//   - JitterDHCPv6 (dhcpv6.go)
//
// What it does:
//  1. Ensures Solicit RT is strictly greater than
//     initial per RFC 8415 section 18.2.1.
//  2. Uses signed jitter for other message types.
//
// Example:
//
//	Solicit with 1s initial returns a duration
//	between 1s+1ns and 1.1s.
func FirstDHCPv6RT(messageType DHCPv6MessageType, initial time.Duration) time.Duration {
	if messageType != DHCPv6MessageSolicit {
		return JitterDHCPv6(initial)
	}

	if initial/dhcpv6JitterDivisor <= 0 {
		return initial + 1
	}

	extra, err := rand.Int(rand.Reader, big.NewInt(int64(initial/dhcpv6JitterDivisor)))
	if err != nil {
		return initial + initial/dhcpv6JitterDivisor
	}

	return initial + time.Duration(extra.Int64()) + 1
}

// NextDHCPv6RT computes the next RFC 8415
// retransmission timeout capped at maximum.
//
// Callstack: dhcpv6 > [timers] > rt
//
// Called by:
//
//	NextDHCPv6RSInterval (ra.go) and exchange loops.
//
// Calls:
//   - JitterDHCPv6 (dhcpv6.go)
//
// What it does:
//  1. Doubles previous with RFC 8415 jitter.
//  2. Clamps to jittered maximum when exceeded.
//
// Example:
//
//	With 10s previous and 30s max, returns around
//	20s with +-10% jitter.
func NextDHCPv6RT(previous, maximum time.Duration) time.Duration {
	next := previous + JitterDHCPv6(previous)
	if maximum > 0 && next > maximum {
		return JitterDHCPv6(maximum)
	}

	return next
}

// JitterDHCPv6 applies RFC 8415 +-10% randomization.
//
// Callstack: dhcpv6 > [timers] > jitter
//
// Called by:
//
//	FirstDHCPv6RT (dhcpv6.go)
//	NextDHCPv6RT (dhcpv6.go)
//
// What it does:
//  1. Draws a random offset in [-d/10, +d/10].
//
// Example:
//
//	JitterDHCPv6(10s) returns a value in [9s, 11s].
func JitterDHCPv6(duration time.Duration) time.Duration {
	span := duration / dhcpv6JitterRangeDivisor
	if span <= 0 {
		return duration
	}

	value, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return duration
	}

	return duration + time.Duration(value.Int64()) - duration/dhcpv6JitterDivisor
}

// Client6Deps supplies external collaborators for
// Client6.
type Client6Deps struct {
	Config       DHCPv6PDConfig
	Log          *slog.Logger
	Clock        clock.Clock
	Links        LinkOps
	Opener       DHCPv6Opener
	OpenRA       func(iface string, log *slog.Logger) (NDPSocket, error)
	ValidateDUID func(raw []byte) error
	GenerateXID  func() ([3]byte, error)
}

// Client6 tracks a DHCPv6-PD / IA_NA lease lifecycle
// over injected transport and clock ports.
type Client6 struct {
	cfg          DHCPv6PDConfig
	log          *slog.Logger
	clk          clock.Clock
	links        LinkOps
	opener       DHCPv6Opener
	openRA       func(iface string, log *slog.Logger) (NDPSocket, error)
	validateDUID func(raw []byte) error
	generateXID  func() ([3]byte, error)
	mu           sync.RWMutex
	lease        DHCPv6PDLease
	declines     chan netip.Addr
	pending      map[netip.Addr]bool
	wake         chan struct{}
	recoveryDone chan struct{}
	recoveryOnce sync.Once
	Events       chan struct{}
}

// NewClient6 validates config and constructs a
// Client6 ready for unit tests or daemon loops.
//
// Callstack: start > addresses > [dhcp] > client6
//
// Called by:
//
//	Daemon DHCPv6 entrypoints and unit tests.
//
// What it does:
//  1. Requires non-empty Iface and DUID.
//  2. Defaults RequestPrefix true when neither
//     RequestPrefix nor RequestAddress is set.
//
// Example:
//
//	Passing an empty DUID returns
//	ErrDHCPv6ConfigRequired immediately.
func NewClient6(deps Client6Deps) (*Client6, error) {
	cfg := deps.Config
	if cfg.Iface == "" || len(cfg.DUID) == 0 {
		return nil, ErrDHCPv6ConfigRequired
	}

	if deps.ValidateDUID != nil {
		if err := deps.ValidateDUID(cfg.DUID); err != nil {
			slog.Warn("dhcpv6: invalid DUID", "iface", cfg.Iface, "err", err)

			return nil, fmt.Errorf("DHCPv6 DUID: %w", err)
		}
	}

	if !cfg.RequestAddress && !cfg.RequestPrefix {
		cfg.RequestPrefix = true
	}

	cfg.DUID = bytes.Clone(cfg.DUID)
	if cfg.CachedLease != nil {
		cached := netstate.CloneDHCPv6Lease(*cfg.CachedLease)
		cfg.CachedLease = &cached
	}

	log := deps.Log
	if log == nil {
		log = slog.Default()
	}

	clk := deps.Clock
	if clk == nil {
		clk = clock.NewReal()
	}

	var emptyLease DHCPv6PDLease

	return &Client6{
		cfg:          cfg,
		log:          log.With("component", "dhcpv6", "iface", cfg.Iface),
		clk:          clk,
		links:        deps.Links,
		opener:       deps.Opener,
		openRA:       deps.OpenRA,
		validateDUID: deps.ValidateDUID,
		generateXID:  deps.GenerateXID,
		mu:           sync.RWMutex{},
		lease:        emptyLease,
		declines:     make(chan netip.Addr, dhcpv6DeclinesBuffer),
		pending:      make(map[netip.Addr]bool),
		wake:         make(chan struct{}, 1),
		recoveryDone: make(chan struct{}),
		recoveryOnce: sync.Once{},
		Events:       make(chan struct{}, 1),
	}, nil
}

// LastLease returns a cloned snapshot of the latest
// published DHCPv6PDLease.
//
// Callstack: status > [dhcp] > client6
//
// Called by:
//
//	Watchers reading Events and status handlers.
//
// Calls:
//   - netstate.CloneDHCPv6Lease
//
// What it does:
//  1. Clones stored lease slices under RLock.
//
// Example:
//
//	Calling LastLease after Events fires returns
//	the current delegated prefixes and DNS servers.
func (client *Client6) LastLease() DHCPv6PDLease {
	client.mu.RLock()
	defer client.mu.RUnlock()

	return netstate.CloneDHCPv6Lease(client.lease)
}

// Publish stores lease and signals Events without
// blocking.
//
// Callstack: dhcpv6 > [client6] > publish
//
// Called by:
//
//	Client6 state transitions and transport wrappers.
//
// What it does:
//  1. Updates client.lease and clears declined
//     addresses no longer present.
//  2. Sends a coalesced notification on Events.
//
// Example:
//
//	Publishing a new lease wakes downstream prefix
//	delegation watchers once.
func (client *Client6) Publish(lease DHCPv6PDLease) {
	client.mu.Lock()
	client.lease = netstate.CloneDHCPv6Lease(lease)

	for address := range client.pending {
		present := false

		for _, assigned := range lease.Addresses {
			if assigned.Address == address {
				present = true

				break
			}
		}

		if !present {
			delete(client.pending, address)
		}
	}

	client.mu.Unlock()
	select {
	case client.Events <- struct{}{}:
	default:
	}
}

// RecoveryDone returns a channel that closes when
// initial cached lease recovery completes.
//
// Callstack: start > [client6] > ready
//
// Called by:
//
//	Startup readiness waiters.
//
// What it does:
//  1. Returns the one-shot recoveryDone channel.
//
// Example:
//
//	Callers select on RecoveryDone alongside
//	ctx.Done before installing fallback addresses.
func (client *Client6) RecoveryDone() <-chan struct{} {
	return client.recoveryDone
}

// CompleteRecovery closes RecoveryDone at most once.
//
// Callstack: start > [client6] > ready
//
// Called by:
//
//	Client6 recovery runners on completion or exit.
//
// What it does:
//  1. Closes recoveryDone via [sync.Once].
//
// Example:
//
//	Completing cached lease validation unblocks
//	startup readiness immediately.
func (client *Client6) CompleteRecovery() {
	client.recoveryOnce.Do(func() { close(client.recoveryDone) })
}

// Wake signals an unleased Client6 to restart its
// Solicit backoff immediately.
//
// Callstack: ra > [client6] > wake
//
// Called by:
//
//	RA wake watchers and link recovery callbacks.
//
// What it does:
//  1. Sends a non-blocking signal on client.wake.
//
// Example:
//
//	An M-flag Router Advertisement triggers Wake to
//	send a fresh Solicit immediately.
func (client *Client6) Wake() {
	select {
	case client.wake <- struct{}{}:
	default:
	}
}

// DeclineAddress queues an active IA_NA address for
// DHCPv6 Decline after DAD failure.
//
// Callstack: dad > [client6] > decline
//
// Called by:
//
//	Duplicate address detection watchers.
//
// What it does:
//  1. Verifies address belongs to lease.Addresses
//     and is not already queued.
//  2. Enqueues address unless ctx has ended.
//
// Example:
//
//	A colliding IA_NA address returns true and is
//	queued once for a Decline message.
func (client *Client6) DeclineAddress(ctx context.Context, address netip.Addr) bool {
	client.mu.Lock()
	found := false

	for _, assigned := range client.lease.Addresses {
		if assigned.Address == address {
			found = true

			break
		}
	}

	if !found || client.pending[address] {
		client.mu.Unlock()

		return false
	}

	client.pending[address] = true
	client.mu.Unlock()
	select {
	case <-ctx.Done():
		client.mu.Lock()
		delete(client.pending, address)
		client.mu.Unlock()

		return false
	case client.declines <- address:
		return true
	}
}

func parsePrefixAssociation(
	options []DHCPv6IAPDOption,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
) ([]DelegatedPrefix, time.Time, time.Time, bool, error) {
	var association *DHCPv6IAPDOption

	for idx := range options {
		if options[idx].IAID != iaid {
			continue
		}

		if association != nil {
			return nil, time.Time{}, time.Time{}, false, ErrDHCPv6DuplicateIAPD
		}

		association = &options[idx]
	}

	if association != nil {
		if association.HasStatus && association.StatusCode == DHCPv6StatusNoBinding {
			return nil, time.Time{}, time.Time{}, false, ErrDHCPv6NoBinding
		}

		if association.HasStatus && association.StatusCode != DHCPv6StatusSuccess {
			return nil, time.Time{}, time.Time{}, true, nil
		}

		prefixes, shortest := acceptPrefixes(association.Prefixes, now)
		if previous != nil {
			prefixes, shortest = preserveOmittedPrefixes(
				association.Prefixes,
				previous.Prefixes,
				prefixes,
				shortest,
				now,
			)
		}

		if shortest == 0 {
			return nil, time.Time{}, time.Time{}, true, nil
		}

		renewAt, rebindAt := computeDHCPv6Timers(now, association.T1, association.T2, shortest)

		return prefixes, renewAt, rebindAt, true, nil
	}

	if previous == nil {
		return nil, time.Time{}, time.Time{}, false, nil
	}

	renewAt := previous.RenewAt
	if minimumRenewAt := now.Add(dhcpv6OmittedRenewDelay); renewAt.Before(minimumRenewAt) {
		renewAt = minimumRenewAt
	}

	return append([]DelegatedPrefix(nil), previous.Prefixes...),
		renewAt,
		previous.RebindAt,
		false,
		nil
}

func parseAddressAssociation(
	options []DHCPv6IANAOption,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
) ([]DelegatedAddress, time.Time, time.Time, bool, error) {
	var association *DHCPv6IANAOption

	for idx := range options {
		if options[idx].IAID != iaid {
			continue
		}

		if association != nil {
			return nil, time.Time{}, time.Time{}, false, ErrDHCPv6DuplicateIANA
		}

		association = &options[idx]
	}

	if association != nil {
		if association.HasStatus && association.StatusCode == DHCPv6StatusNoBinding {
			return nil, time.Time{}, time.Time{}, false, ErrDHCPv6NoBinding
		}

		if association.HasStatus && association.StatusCode != DHCPv6StatusSuccess {
			return nil, time.Time{}, time.Time{}, true, nil
		}

		addresses, shortest := acceptAddresses(association.Addresses, now)
		if shortest == 0 {
			return nil, time.Time{}, time.Time{}, true, nil
		}

		renewAt, rebindAt := computeDHCPv6Timers(now, association.T1, association.T2, shortest)

		return addresses, renewAt, rebindAt, true, nil
	}

	if previous == nil {
		return nil, time.Time{}, time.Time{}, false, nil
	}

	renewAt := previous.IANARenewAt
	if minimumRenewAt := now.Add(dhcpv6OmittedRenewDelay); renewAt.Before(minimumRenewAt) {
		renewAt = minimumRenewAt
	}

	return append([]DelegatedAddress(nil), previous.Addresses...),
		renewAt,
		previous.IANARebindAt,
		false,
		nil
}

func acceptPrefixes(
	options []DHCPv6PrefixOption,
	now time.Time,
) ([]DelegatedPrefix, time.Duration) {
	var prefixes []DelegatedPrefix
	shortest := time.Duration(0)

	for _, value := range options {
		if !value.Prefix.IsValid() || value.PreferredLifetime < 0 ||
			value.ValidLifetime <= 0 || value.PreferredLifetime > value.ValidLifetime {
			continue
		}

		if value.HasStatus && value.StatusCode != DHCPv6StatusSuccess {
			continue
		}

		prefix := value.Prefix.Masked()
		if !prefix.Addr().Is6() || prefix.Bits() > 64 {
			continue
		}

		prefixes = append(
			prefixes,
			DelegatedPrefix{
				Prefix:         prefix,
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

func preserveOmittedPrefixes(
	options []DHCPv6PrefixOption,
	previous []DelegatedPrefix,
	prefixes []DelegatedPrefix,
	shortest time.Duration,
	now time.Time,
) ([]DelegatedPrefix, time.Duration) {
	mentioned := make(map[netip.Prefix]bool, len(options))
	for _, value := range options {
		if value.Prefix.IsValid() {
			mentioned[value.Prefix.Masked()] = true
		}
	}

	for _, existing := range previous {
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

func acceptAddresses(
	options []DHCPv6AddressOption,
	now time.Time,
) ([]DelegatedAddress, time.Duration) {
	var addresses []DelegatedAddress
	shortest := time.Duration(0)

	for _, value := range options {
		if value.PreferredLifetime < 0 || value.ValidLifetime <= 0 ||
			value.PreferredLifetime > value.ValidLifetime {
			continue
		}

		if value.HasStatus && value.StatusCode != DHCPv6StatusSuccess {
			continue
		}

		addr := value.Address
		if !addr.IsValid() || !addr.Is6() || addr.Is4In6() ||
			addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
			continue
		}

		addresses = append(
			addresses,
			DelegatedAddress{
				Address:        addr,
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

func computeDHCPv6Timers(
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
