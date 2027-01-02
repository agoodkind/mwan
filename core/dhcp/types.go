// Package dhcp implements pure DHCPv4, DHCPv6-PD,
// Router Advertisement readiness, and lease envelope
// state machines independent of raw sockets and OS
// persistence.
package dhcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/core/netstate"
)

type (
	// LeaseProtocol identifies DHCPv4 or DHCPv6 files.
	LeaseProtocol = netstate.LeaseProtocol
	// LeaseState classifies DHCPv4 state transitions.
	LeaseState = netstate.LeaseState
	// LeaseRoute stores one route from a DHCPv4 ACK.
	LeaseRoute = netstate.LeaseRoute
	// LeaseInfo stores one snapshot of DHCPv4 state.
	LeaseInfo = netstate.LeaseInfo
	// Config configures a DHCPv4 client session.
	Config = netstate.DHCPConfig
	// DHCPv6PDConfig configures a DHCPv6 session.
	DHCPv6PDConfig = netstate.DHCPv6PDConfig
	// DHCPv6PDLease retains DHCPv6 metadata.
	DHCPv6PDLease = netstate.DHCPv6PDLease
	// DelegatedPrefix records a DHCPv6-PD prefix.
	DelegatedPrefix = netstate.DelegatedPrefix
	// DelegatedAddress records a DHCPv6 IA_NA address.
	DelegatedAddress = netstate.DelegatedAddress
)

const (
	// LeaseProtocolDHCPv4 identifies a DHCPv4 lease.
	LeaseProtocolDHCPv4 = netstate.LeaseProtocolDHCPv4
	// LeaseProtocolDHCPv6 identifies a DHCPv6 lease.
	LeaseProtocolDHCPv6 = netstate.LeaseProtocolDHCPv6

	// LeaseInit marks a client before discovery.
	LeaseInit = netstate.LeaseInit
	// LeaseSelecting marks a client collecting offers.
	LeaseSelecting = netstate.LeaseSelecting
	// LeaseRequesting marks a client requesting an
	// offered lease.
	LeaseRequesting = netstate.LeaseRequesting
	// LeaseBound marks an active bound lease.
	LeaseBound = netstate.LeaseBound
	// LeaseRenewing marks unicast renewal before T2.
	LeaseRenewing = netstate.LeaseRenewing
	// LeaseRebinding marks broadcast rebinding.
	LeaseRebinding = netstate.LeaseRebinding
	// LeaseExpired marks a lease that expired.
	LeaseExpired = netstate.LeaseExpired
)

// LinkInfo stores the kernel link identity needed
// for DHCP lease origin validation.
type LinkInfo struct {
	Index        int
	Name         string
	HardwareAddr net.HardwareAddr
	Up           bool
	Running      bool
}

// DHCPv4MessageType classifies a decoded DHCPv4
// message without importing wire-codec packages.
type DHCPv4MessageType uint8

const (
	// DHCPv4MessageUnknown marks an unset type.
	DHCPv4MessageUnknown DHCPv4MessageType = iota
	// DHCPv4MessageDiscover starts DORA discovery.
	DHCPv4MessageDiscover
	// DHCPv4MessageOffer proposes a lease.
	DHCPv4MessageOffer
	// DHCPv4MessageRequest requests or renews a lease.
	DHCPv4MessageRequest
	// DHCPv4MessageAck confirms a lease.
	DHCPv4MessageAck
	// DHCPv4MessageNak rejects a lease request.
	DHCPv4MessageNak
)

// DHCPv4Message carries wire-independent DHCPv4
// fields between core state logic and transports.
type DHCPv4Message struct {
	Type              DHCPv4MessageType
	HardwareAddr      net.HardwareAddr
	YourIP            net.IP
	SubnetMask        net.IPMask
	Gateway           net.IP
	Routes            []LeaseRoute
	HasClasslessRoute bool
	ClasslessRouteErr error
	DNS               []net.IP
	Server            net.IP
	LeaseTime         time.Duration
	RenewalTime       time.Duration
	RebindingTime     time.Duration
}

// ErrDHCPv4NoResponse reports that a DHCPv4 exchange
// ended without a server reply.
var ErrDHCPv4NoResponse = errors.New("DHCPv4 server did not respond")

// DHCPv4NakError reports a DHCPNAK rejection from a
// server.
type DHCPv4NakError struct {
	Server net.IP
	YourIP net.IP
}

// Error formats a DHCPv4 NAK rejection message.
//
// Callstack: dhcp > [DHCPv4NakError] > error
//
// Called by:
//
//	Error formatting and structured logging.
//
// What it does:
//  1. Returns a fixed human-readable NAK string.
//
// Example:
//
//	Logging a rejected renewal prints "DHCPv4 NAK".
func (e *DHCPv4NakError) Error() string {
	return "DHCPv4 NAK received"
}

// DHCPv6MessageType classifies a decoded DHCPv6
// message without importing wire-codec packages.
type DHCPv6MessageType uint8

const (
	// DHCPv6MessageUnknown marks an unset type.
	DHCPv6MessageUnknown DHCPv6MessageType = iota
	// DHCPv6MessageSolicit locates DHCPv6 servers.
	DHCPv6MessageSolicit
	// DHCPv6MessageAdvertise advertises a server.
	DHCPv6MessageAdvertise
	// DHCPv6MessageRequest asks for assignments.
	DHCPv6MessageRequest
	// DHCPv6MessageConfirm checks cached addresses.
	DHCPv6MessageConfirm
	// DHCPv6MessageRenew extends leases with one peer.
	DHCPv6MessageRenew
	// DHCPv6MessageRebind extends leases with any peer.
	DHCPv6MessageRebind
	// DHCPv6MessageReply answers a client exchange.
	DHCPv6MessageReply
	// DHCPv6MessageDecline rejects a duplicate address.
	DHCPv6MessageDecline
)

// String returns the RFC 8415 name for messageType.
//
// Callstack: dhcp > [DHCPv6MessageType] > log
//
// Called by:
//
//	DHCPv6 logging and error wrapping.
//
// What it does:
//  1. Maps each DHCPv6MessageType to its RFC name.
//
// Example:
//
//	DHCPv6MessageSolicit.String() returns "SOLICIT".
func (m DHCPv6MessageType) String() string {
	switch m {
	case DHCPv6MessageUnknown:
		return "UNKNOWN"
	case DHCPv6MessageSolicit:
		return "SOLICIT"
	case DHCPv6MessageAdvertise:
		return "ADVERTISE"
	case DHCPv6MessageRequest:
		return "REQUEST"
	case DHCPv6MessageConfirm:
		return "CONFIRM"
	case DHCPv6MessageRenew:
		return "RENEW"
	case DHCPv6MessageRebind:
		return "REBIND"
	case DHCPv6MessageReply:
		return "REPLY"
	case DHCPv6MessageDecline:
		return "DECLINE"
	default:
		return "UNKNOWN"
	}
}

// DHCPv6StatusCode identifies RFC 8415 status codes.
type DHCPv6StatusCode uint16

const (
	// DHCPv6StatusSuccess indicates RFC 8415 Success.
	DHCPv6StatusSuccess DHCPv6StatusCode = 0
	// DHCPv6StatusNoBinding indicates NoBinding (3).
	DHCPv6StatusNoBinding DHCPv6StatusCode = 3
)

// String returns a readable status code label.
//
// Callstack: dhcp > [DHCPv6StatusCode] > log
//
// Called by:
//
//	DHCPv6 reply validation and warning logs.
//
// What it does:
//  1. Returns Success, NoBinding, or an unknown code.
//
// Example:
//
//	DHCPv6StatusNoBinding.String() returns "NoBinding".
func (code DHCPv6StatusCode) String() string {
	switch code {
	case DHCPv6StatusSuccess:
		return "Success"
	case DHCPv6StatusNoBinding:
		return "NoBinding"
	default:
		return "StatusError"
	}
}

// DHCPv6PrefixOption stores one decoded IA_Prefix
// option inside an IA_PD association.
type DHCPv6PrefixOption struct {
	Prefix            netip.Prefix
	PreferredLifetime time.Duration
	ValidLifetime     time.Duration
	HasStatus         bool
	StatusCode        DHCPv6StatusCode
}

// DHCPv6AddressOption stores one decoded IA_Address
// option inside an IA_NA association.
type DHCPv6AddressOption struct {
	Address           netip.Addr
	PreferredLifetime time.Duration
	ValidLifetime     time.Duration
	HasStatus         bool
	StatusCode        DHCPv6StatusCode
}

// DHCPv6IAPDOption stores one decoded IA_PD option.
type DHCPv6IAPDOption struct {
	IAID       uint32
	T1         time.Duration
	T2         time.Duration
	HasStatus  bool
	StatusCode DHCPv6StatusCode
	Prefixes   []DHCPv6PrefixOption
}

// DHCPv6IANAOption stores one decoded IA_NA option.
type DHCPv6IANAOption struct {
	IAID       uint32
	T1         time.Duration
	T2         time.Duration
	HasStatus  bool
	StatusCode DHCPv6StatusCode
	Addresses  []DHCPv6AddressOption
}

// DHCPv6Message stores wire-independent DHCPv6
// fields exchanged by core logic and transports.
type DHCPv6Message struct {
	MessageType   DHCPv6MessageType
	TransactionID [3]byte
	ClientID      []byte
	ServerID      []byte
	HasPreference bool
	Preference    uint8
	HasStatus     bool
	StatusCode    DHCPv6StatusCode
	HasSolMaxRT   bool
	SolMaxRT      uint32
	ElapsedTime   time.Duration
	UseDNS        bool
	DNS           []netip.Addr
	IAPD          []DHCPv6IAPDOption
	IANA          []DHCPv6IANAOption
}

// RouterAdvertisement holds the subset of ICMPv6 RA
// fields needed for DHCPv6 readiness and wake logic.
type RouterAdvertisement struct {
	From                 netip.Addr
	HopLimit             int
	RouterLifetime       time.Duration
	ManagedConfiguration bool
	OtherConfiguration   bool
}

// LeaseClockSnapshot records wall and boot clocks
// when a lease record is persisted.
type LeaseClockSnapshot struct {
	WallTime time.Time     `json:"wall_time"`
	BootID   string        `json:"boot_id"`
	Uptime   time.Duration `json:"uptime"`
}

// LeaseRecord stores identity and protocol payload
// for restart validation.
type LeaseRecord struct {
	ConnectionID     string             `json:"connection_id"`
	Protocol         LeaseProtocol      `json:"protocol"`
	InterfaceName    string             `json:"interface_name"`
	LinkHardwareAddr net.HardwareAddr   `json:"link_hardware_addr"`
	ProtocolIdentity []byte             `json:"protocol_identity"`
	Clock            LeaseClockSnapshot `json:"clock"`
	Payload          json.RawMessage    `json:"payload"`
}

// OwnedReleaseReceipts separates ordinary ownership
// receipts from required NPT edge addresses.
type OwnedReleaseReceipts struct {
	LinksPresent        bool `json:"links_present"`
	AddressesPresent    bool `json:"addresses_present"`
	KernelPolicyPresent bool `json:"kernel_policy_present"`
	VirtualLinks        int  `json:"virtual_links"`
	Memberships         int  `json:"memberships"`
	OrdinaryObjects     int  `json:"ordinary_objects"`
	Promotions          int  `json:"promotions"`
	KernelFields        int  `json:"kernel_fields"`
	NPTEdges            int  `json:"npt_edges"`
	PreviousBoot        bool `json:"previous_boot"`
}

// Released reports whether ordinary ownership
// receipts for a connection cleared on this boot.
//
// Callstack: release > [dhcp] > receipts
//
// Called by:
//
//	Connection release verification callers.
//
// What it does:
//  1. Checks that no previous-boot or ordinary
//     ownership receipts remain while allowing
//     current-boot NPT edge addresses.
//
// Example:
//
//	A receipt with zero ordinary objects and one
//	current-boot NPT edge returns true.
func (receipts OwnedReleaseReceipts) Released() bool {
	return !receipts.PreviousBoot &&
		receipts.VirtualLinks == 0 &&
		receipts.Memberships == 0 &&
		receipts.OrdinaryObjects == 0 &&
		receipts.Promotions == 0 &&
		receipts.KernelFields == 0
}

// DHCPv6PDStore publishes active DHCPv6 leases per
// interface and exposes Prefix for prefix delegation
// consumers.
type DHCPv6PDStore struct {
	mu     sync.RWMutex
	leases map[string]DHCPv6PDLease
}

// NewDHCPv6PDStore creates an empty thread-safe
// DHCPv6PDStore.
//
// Callstack: start > addresses > [dhcp] > store
//
// Called by:
//
//	Daemon startup and DHCPv6 tests.
//
// What it does:
//  1. Allocates a map storing cloned DHCPv6PDLease
//     snapshots keyed by interface name.
//
// Example:
//
//	Startup allocates NewDHCPv6PDStore so NPT and
//	prefix delegation read delegated prefixes.
func NewDHCPv6PDStore() *DHCPv6PDStore {
	return &DHCPv6PDStore{
		mu:     sync.RWMutex{},
		leases: make(map[string]DHCPv6PDLease),
	}
}

// Set stores a cloned copy of lease for iface.
//
// Callstack: addresses > [dhcp] > store
//
// Called by:
//
//	DHCPv6 client renewal handlers and tests.
//
// Calls:
//   - netstate.CloneDHCPv6Lease
//
// What it does:
//  1. Clones lease slices under lock so callers
//     cannot mutate stored state.
//
// Example:
//
//	Storing a renewed /56 on enwan0 replaces the
//	prior lease snapshot for enwan0.
func (store *DHCPv6PDStore) Set(
	iface string,
	lease DHCPv6PDLease,
) {
	store.mu.Lock()
	store.leases[iface] = netstate.CloneDHCPv6Lease(lease)
	store.mu.Unlock()
}

// Delete removes the stored DHCPv6 lease for iface.
//
// Callstack: addresses > [dhcp] > store
//
// Called by:
//
//	Reload and lease expiry handlers.
//
// What it does:
//  1. Deletes iface from the lease map under lock.
//
// Example:
//
//	Expiring enwan0 clears its delegated prefixes
//	from downstream consumers.
func (store *DHCPv6PDStore) Delete(iface string) {
	store.mu.Lock()
	delete(store.leases, iface)
	store.mu.Unlock()
}

// Get returns a cloned snapshot of the DHCPv6 lease
// for iface.
//
// Callstack: consumers > [dhcp] > store
//
// Called by:
//
//	NPT, resolver, and status handlers.
//
// Calls:
//   - netstate.CloneDHCPv6Lease
//
// What it does:
//  1. Returns a deep copy of the stored lease and
//     reports whether iface had an entry.
//
// Example:
//
//	Get("enwan0") returns the active lease snapshot
//	without sharing mutable slices.
func (store *DHCPv6PDStore) Get(
	iface string,
) (DHCPv6PDLease, bool) {
	store.mu.RLock()
	lease, ok := store.leases[iface]
	store.mu.RUnlock()

	return netstate.CloneDHCPv6Lease(lease), ok
}

// Prefix returns the first valid delegated prefix
// for iface, matching core/prefixdelegation.
//
// Callstack: prefixdelegation > [dhcp] > store
//
// Called by:
//
//	core/prefixdelegation and NPT callers.
//
// What it does:
//  1. Looks up iface under a read lock and returns
//     the first valid DelegatedPrefix.
//  2. Returns (zero, false) when no valid prefix is
//     stored for iface.
//
// Example:
//
//	Prefix("enwan0") returns 2001:db8:100::/56, true
//	when enwan0 holds an active delegation.
func (store *DHCPv6PDStore) Prefix(
	iface string,
) (netip.Prefix, bool) {
	if store == nil {
		return netip.Prefix{}, false
	}

	store.mu.RLock()
	lease, ok := store.leases[iface]
	store.mu.RUnlock()
	if !ok {
		return netip.Prefix{}, false
	}

	for _, prefix := range lease.Prefixes {
		if prefix.Prefix.IsValid() {
			return prefix.Prefix.Masked(), true
		}
	}

	return netip.Prefix{}, false
}

// LinkOps inspects kernel links without importing
// netlink packages into core/dhcp.
type LinkOps interface {
	LookupLink(iface string) (LinkInfo, error)
}

// DHCPv4Transport executes wire-level DHCPv4 message
// exchanges for one interface session.
type DHCPv4Transport interface {
	InterfaceAddr() net.HardwareAddr
	DiscoverOffer(
		ctx context.Context,
		clientID []byte,
	) (DHCPv4Message, error)
	RequestFromOffer(
		ctx context.Context,
		offer DHCPv4Message,
		clientID []byte,
	) (DHCPv4Message, error)
	Renew(
		ctx context.Context,
		current LeaseInfo,
		clientID []byte,
	) (DHCPv4Message, error)
	Rebind(
		ctx context.Context,
		current LeaseInfo,
		clientID []byte,
	) (DHCPv4Message, error)
	SendRestartRequest(
		ctx context.Context,
		requestedIP net.IP,
		clientID []byte,
	) (DHCPv4Message, error)
	Close() error
}

// DHCPv4Opener opens a DHCPv4Transport for a fresh,
// broadcast, or unicast renewal exchange.
type DHCPv4Opener func(
	unicast *LeaseInfo,
	timeout time.Duration,
	retries int,
) (DHCPv4Transport, error)

// DHCPv6Transport sends one DHCPv6 message and waits
// for a matching reply within ctx.
type DHCPv6Transport interface {
	SendAndRead(
		ctx context.Context,
		msg DHCPv6Message,
		match func(DHCPv6Message) bool,
	) (DHCPv6Message, error)
	Close() error
}

// DHCPv6Opener opens a DHCPv6Transport bound to an
// interface with a transport-level timeout.
type DHCPv6Opener func(
	iface string,
	timeout time.Duration,
) (DHCPv6Transport, error)

// NDPSocket sends Router Solicitations and reads
// Router Advertisements on one interface.
type NDPSocket interface {
	ReceiveRA(
		ctx context.Context,
		timeout time.Duration,
		solicit bool,
	) (RouterAdvertisement, error)
	Close() error
}

// LeaseStore persists and loads verified lease
// records for restart recovery.
type LeaseStore interface {
	Save(record LeaseRecord) error
	Load(
		connectionID string,
		protocol LeaseProtocol,
	) (LeaseRecord, error)
	Delete() error
}

// BootClock reads the monotonic boot-time duration
// used for lease recovery across suspends.
type BootClock interface {
	BootTime() (time.Duration, error)
}
