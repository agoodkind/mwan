package addresses

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

const (
	ifaFDADFailed  = 0x08
	ifaFDeprecated = 0x20
	ifaFTentative  = 0x40
)

var errBackendRequired = errors.New("addresses: backend is required")

// LinkInfo holds the link attributes needed for
// DHCP identity checks and NPT edge verification.
type LinkInfo struct {
	Index        int
	Name         string
	Type         string
	HardwareAddr string
	Alias        string
	ParentIndex  int
	Identity     string
}

// StaticReconciler reconciles owned static addresses,
// routes, NPT edges, and tunnel endpoint routes.
type StaticReconciler interface {
	PruneRemoved(desiredFamilies map[string]map[string]bool) error
	ReconcileFamilyRoutesWithLifetimesRetaining(
		ctx context.Context,
		connection interfaceintent.Connection,
		family string,
		settings interfaceintent.Family,
		routes []netstate.OwnedRoute,
		ready netstate.OwnedLinkResult,
		lifetimes map[netip.Prefix]netstate.OwnedAddressLifetime,
		retention netstate.RecordedRetention,
	) error
	EnsureNPTEdge(
		request netstate.NPTEdgeRequest,
		ifIndex int,
	) (netstate.NPTEdgeRecord, error)
	RecordedNPTEdges() []netstate.NPTEdgeRecord
	ReleaseNPTEdge(record netstate.NPTEdgeRecord) error
	EnsureTunnelEndpointRoute(
		ctx context.Context,
		log *slog.Logger,
		connectionID string,
		want netstate.RouteSpec,
	) error
	ReleaseTunnelEndpointRoutes(
		ctx context.Context,
		log *slog.Logger,
		keep map[string]bool,
	) error
}

// LeaseStore persists and loads DHCPv4 and DHCPv6
// recovery leases on disk.
type LeaseStore interface {
	PruneUnconfigured(active map[string]bool) error
	LoadDHCPv4(
		connectionID string,
		ifIndex int,
		actualName string,
		clientID []byte,
	) (*netstate.LeaseInfo, error)
	SaveDHCPv4(
		connectionID string,
		ifaceName string,
		clientID []byte,
		lease netstate.LeaseInfo,
	) error
	LoadDHCPv6(
		connectionID string,
		ifIndex int,
		actualName string,
		config netstate.DHCPv6PDConfig,
	) (*netstate.DHCPv6PDLease, error)
	SaveDHCPv6(
		connectionID string,
		lease netstate.DHCPv6PDLease,
	) error
	Delete(connectionID string, protocol netstate.LeaseProtocol) error
}

// DHCPv4Client manages one live DHCPv4 client loop.
type DHCPv4Client interface {
	Events() <-chan netstate.LeaseInfo
	LastLease() netstate.LeaseInfo
	VerifyLease()
}

// DHCPv6Client manages one live DHCPv6 client loop.
type DHCPv6Client interface {
	Events() <-chan struct{}
	LastLease() netstate.DHCPv6PDLease
	RecoveryDone() <-chan struct{}
	Wake()
	DeclineAddress(address netip.Addr) bool
}

// LinkBackend supplies Linux link, address, and DAD subscription
// operations for core/kernel/addresses.
type LinkBackend interface {
	LinkByIndex(index int) (LinkInfo, error)
	LinkByName(name string) (LinkInfo, error)
	ListAddrs(
		ctx context.Context,
		log *slog.Logger,
		iface string,
	) ([]netstate.CurrentAddr, error)
	SubscribeAddrUpdates(
		ctx context.Context,
	) (<-chan netstate.AddrUpdate, <-chan error, func(), error)
	ObserveLegacyLink(
		connection interfaceintent.Connection,
	) (LinkInfo, error)
	VerifyNPTLocalAddress(ifIndex int, prefix netip.Prefix) error
}

// Backend supplies host netlink, journal, lease store,
// and DHCP client operations for core/kernel/addresses.
type Backend struct {
	LinkBackend

	OpenStaticReconciler func(stateFile string) (StaticReconciler, error)
	OpenLeaseStore       func(leaseDir string) (LeaseStore, error)
	StartDHCPv4          func(
		ctx context.Context,
		log *slog.Logger,
		cfg netstate.DHCPConfig,
	) DHCPv4Client
	StartDHCPv6 func(
		ctx context.Context,
		log *slog.Logger,
		cfg netstate.DHCPv6PDConfig,
	) (DHCPv6Client, error)
}
