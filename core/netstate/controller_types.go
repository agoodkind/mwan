package netstate

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
)

// RouteSpec defines one kernel routing table entry
// requested by controller modules.
type RouteSpec struct {
	Family   string
	Dest     string
	Via      string
	Dev      string
	TableID  int
	Metric   int
	Protocol int
}

// OwnedLinkStatus reports the kernel reconciliation
// state of one configured connection.
type OwnedLinkStatus string

const (
	// OwnedLinkReady marks a link present with applied
	// settings.
	OwnedLinkReady OwnedLinkStatus = "ready"
	// OwnedLinkWaiting marks a required link that is
	// currently absent.
	OwnedLinkWaiting OwnedLinkStatus = "waiting"
	// OwnedLinkPendingRename marks a physical link
	// awaiting boot-time udev renaming.
	OwnedLinkPendingRename OwnedLinkStatus = "pending-rename"
	// OwnedLinkFailed marks a failed link operation.
	OwnedLinkFailed OwnedLinkStatus = "failed"
	// OwnedLinkRemoved marks a deleted stale virtual
	// link.
	OwnedLinkRemoved OwnedLinkStatus = "removed"
)

// OwnedLinkResult records one connection's observed
// link reconciliation result.
type OwnedLinkResult struct {
	ConnectionID string
	Name         string
	ActualName   string
	IfIndex      int
	Status       OwnedLinkStatus
	Dependency   string
	Operation    string
	Err          error
}

// OwnedLinkPreparer applies per-link kernel settings
// to an owned link before links brings it up.
type OwnedLinkPreparer func(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
	link OwnedLinkResult,
) error

// NPTEdgeRequest authorizes one separately scoped
// IPv6 NPT translation edge address.
type NPTEdgeRequest struct {
	ConnectionID connectionid.ID
	Interface    string
	Prefix       netip.Prefix
}

// NPTEdgeRecord stores the verified link identity
// for one scoped provider edge address.
type NPTEdgeRecord struct {
	ConnectionID   connectionid.ID `json:"connection_id"`
	Interface      string          `json:"interface"`
	InterfaceIndex int             `json:"interface_index"`
	LinkIdentity   string          `json:"link_identity"`
	Prefix         netip.Prefix    `json:"prefix"`
}

// SysctlRunner reads and writes kernel sysctl keys.
type SysctlRunner interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
	DryRun() bool
}

// DelegatedPrefix records a DHCPv6-PD prefix and its
// absolute lifetimes.
type DelegatedPrefix struct {
	Prefix         netip.Prefix
	PreferredUntil time.Time
	ValidUntil     time.Time
}

// DelegatedAddress records a DHCPv6 IA_NA address
// and its absolute lifetimes.
type DelegatedAddress struct {
	Address        netip.Addr
	PreferredUntil time.Time
	ValidUntil     time.Time
}

// DHCPv6PDLease retains protocol metadata for renewal
// and lease recovery.
type DHCPv6PDLease struct {
	LinkName         string
	LinkIndex        int
	LinkHardwareAddr net.HardwareAddr
	DUID             []byte
	IAID             uint32
	IANAIAID         uint32
	ServerID         []byte
	AcquiredAt       time.Time
	RenewAt          time.Time
	RebindAt         time.Time
	IANARenewAt      time.Time
	IANARebindAt     time.Time
	Prefixes         []DelegatedPrefix
	Addresses        []DelegatedAddress
	RequestAddress   bool
	RequestPrefix    bool
	Hint             netip.Prefix
	WaitForRA        bool
	UseDNS           bool
	DNS              []netip.Addr
}

// DHCPv6PDStore publishes current MWAN-owned DHCPv6
// assignments to downstream consumers.
type DHCPv6PDStore struct {
	mu     sync.RWMutex
	leases map[string]DHCPv6PDLease
}

// NewDHCPv6PDStore allocates an empty thread-safe
// DHCPv6PDStore.
//
// Callstack: start > addresses > [netstate] > store
//
// Called by:
//
//	addresses.Init and DHCPv6 tests.
//
// What it does:
//  1. Initializes a concurrency-safe map storing
//     cloned DHCPv6PDLease values per interface.
//
// Example:
//
//	Addresses module startup creates NewDHCPv6PDStore
//	and publishes it on controller.Env.Delegations.
func NewDHCPv6PDStore() *DHCPv6PDStore {
	return &DHCPv6PDStore{
		mu:     sync.RWMutex{},
		leases: make(map[string]DHCPv6PDLease),
	}
}

// Set stores a cloned copy of lease for iface.
//
// Callstack: addresses > [netstate] > store
//
// Called by:
//
//	DHCPv6 client renewal and test harnesses.
//
// Calls:
//   - CloneDHCPv6Lease (controller_types.go)
//
// What it does:
//  1. Clones lease slices under the write lock so
//     callers cannot mutate stored state.
//
// Example:
//
//	Renewing 2001:db8:100::/56 on enwan0 stores a
//	cloned lease under key "enwan0".
func (store *DHCPv6PDStore) Set(
	iface string,
	lease DHCPv6PDLease,
) {
	store.mu.Lock()
	store.leases[iface] = CloneDHCPv6Lease(lease)
	store.mu.Unlock()
}

// Delete removes the stored DHCPv6 lease for iface.
//
// Callstack: addresses > [netstate] > store
//
// Called by:
//
//	addresses reload and lease expiry paths.
//
// What it does:
//  1. Deletes iface from the lease map under the
//     write lock.
//
// Example:
//
//	Removing enwan0 during reload clears its stored
//	DHCPv6 lease entry.
func (store *DHCPv6PDStore) Delete(iface string) {
	store.mu.Lock()
	delete(store.leases, iface)
	store.mu.Unlock()
}

// Get reads a cloned snapshot of the DHCPv6 lease
// for iface.
//
// Callstack: npt/resolver > [netstate] > store
//
// Called by:
//
//	npt, resolver, and ovs delegation consumers.
//
// Calls:
//   - CloneDHCPv6Lease (controller_types.go)
//
// What it does:
//  1. Reads and clones the stored lease under a read
//     lock and reports whether iface had an entry.
//
// Example:
//
//	NPT queries Get("enwan0") to read the delegated
//	/56 prefix for RFC 6296 translation.
func (store *DHCPv6PDStore) Get(
	iface string,
) (DHCPv6PDLease, bool) {
	store.mu.RLock()
	lease, ok := store.leases[iface]
	store.mu.RUnlock()

	return CloneDHCPv6Lease(lease), ok
}

// CloneDHCPv6Lease returns a deep copy of lease's
// mutable slices.
//
// Callstack: addresses > [netstate] > clone
//
// Called by:
//
//	DHCPv6PDStore.Set (controller_types.go)
//	DHCPv6PDStore.Get (controller_types.go)
//
// What it does:
//  1. Copies DUID, ServerID, LinkHardwareAddr,
//     Prefixes, Addresses, and DNS slices.
//
// Example:
//
//	Cloning a lease before publishing isolates the
//	store from subsequent client slice mutations.
func CloneDHCPv6Lease(lease DHCPv6PDLease) DHCPv6PDLease {
	lease.DUID = bytes.Clone(lease.DUID)
	lease.ServerID = bytes.Clone(lease.ServerID)
	lease.LinkHardwareAddr = bytes.Clone(lease.LinkHardwareAddr)
	lease.Prefixes = append([]DelegatedPrefix(nil), lease.Prefixes...)
	lease.Addresses = append([]DelegatedAddress(nil), lease.Addresses...)
	lease.DNS = append([]netip.Addr(nil), lease.DNS...)

	return lease
}
