package bgp

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/netstate"
)

// RouteFamily identifies a BGP unicast address family
// without importing GoBGP packet types.
type RouteFamily uint8

const (
	// RouteFamilyUnknown marks an unset or unsupported family.
	RouteFamilyUnknown RouteFamily = iota
	// RouteFamilyIPv4Unicast selects IPv4 unicast routes.
	RouteFamilyIPv4Unicast
	// RouteFamilyIPv6Unicast selects IPv6 unicast routes.
	RouteFamilyIPv6Unicast
)

// Timer cancels a scheduled callback created by Clock.
type Timer struct {
	stop func() bool
}

// NewTimer wraps a cancellation callback in a Timer.
//
// Callstack: bgp > [NewTimer]
//
// What it does:
//  1. Adapts a cancellation function into a Timer
//     value for custom Clock implementations.
//
// Example value:
//
//	Timer{stop: cancelFn}
func NewTimer(stop func() bool) Timer {
	return Timer{stop: stop}
}

// Stop cancels the scheduled timer callback.
//
// Callstack: bgp > [Stop]
//
// What it does:
//  1. Stop invokes the wrapped cancellation callback
//     and returns false when no callback is set.
//
// Example result when timer was stopped:
//
//	false
func (t Timer) Stop() bool {
	if t.stop == nil {
		return false
	}

	return t.stop()
}

// Clock supplies current time and scheduled timers so
// BGP state machines run deterministically in tests.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, fn func()) Timer
}

// SystemClock implements Clock using the standard time
// package.
type SystemClock struct{}

// Now returns the current system wall-clock time.
//
// Callstack: bgp > [clock]
//
// Called by:
//
//	RetainedTracker.Start (restart.go)
//
// What it does:
//  1. Reads [time.Now] for production deadline math.
//
// Example:
//
//	Graceful restart compares Now against the
//	configured deferral deadline.
func (SystemClock) Now() time.Time {
	return time.Now()
}

// AfterFunc schedules fn to run after d elapses.
//
// Callstack: bgp > [AfterFunc]
//
// What it does:
//  1. AfterFunc starts a standard library timer and
//     wraps its stop method in a Timer value.
//
// Example delay:
//
//	30s
func (SystemClock) AfterFunc(d time.Duration, fn func()) Timer {
	timer := time.AfterFunc(d, fn)

	return NewTimer(timer.Stop)
}

// GracefulRestartConfig carries RFC 4724 settings for
// speaker startup and peer negotiation.
type GracefulRestartConfig struct {
	Enabled             bool
	RestartTime         uint32
	NotificationEnabled bool
}

// NeighborConfig identifies a static BGP peer.
type NeighborConfig struct {
	Address   string
	Interface string
	BFD       *bfd.Timers
}

// AnnounceConfig lists prefixes originated by the speaker.
type AnnounceConfig struct {
	IPv4 []string
	IPv6 []string
}

// Config carries internal BGP speaker settings.
type Config struct {
	Enabled                 bool
	RequireReady            bool
	ASN                     uint32
	RouterID                string
	NextHopV6               string
	KeepaliveSeconds        uint32
	HoldSeconds             uint32
	ListenPort              int32
	Neighbors               []NeighborConfig
	NeighborsV6             []NeighborConfig
	DynamicNeighborPrefixes []netip.Prefix
	DynamicBFD              *bfd.Timers
	LearnedRouteIface       string
	Announce                AnnounceConfig
	GracefulRestart         GracefulRestartConfig
	PreservedForwarding     forwarding.State
}

// SpeakerGlobalConfig carries global parameters used to
// start a Server instance.
type SpeakerGlobalConfig struct {
	ASN             uint32
	RouterID        string
	ListenPort      int32
	BindToDevice    string
	GracefulRestart GracefulRestartConfig
}

// BFDPeerConfig carries BFD parameters in microseconds
// and transport flags for one BGP peer.
type BFDPeerConfig struct {
	Enabled             bool
	Port                uint32
	Multihop            bool
	MinTxMicros         uint32
	MinRxMicros         uint32
	DetectionMultiplier uint32
}

// PeerConfig configures a BGP peer passed to Server.
type PeerConfig struct {
	Address             string
	PeerASN             uint32
	LocalAddress        netip.Addr
	RemotePort          uint32
	BindInterface       string
	ConnectRetrySeconds uint32
	KeepaliveSeconds    uint32
	HoldSeconds         uint32
	Families            []RouteFamily
	BFD                 *BFDPeerConfig
	MultihopTTL         uint8
	GracefulRestart     bool
	RestartTime         uint32
	LocalRestarting     bool
	PeerGroup           string
}

// PeerGroupConfig configures a dynamic BGP peer group.
type PeerGroupConfig struct {
	Name             string
	PeerASN          uint32
	KeepaliveSeconds uint32
	HoldSeconds      uint32
	BindInterface    string
	BFD              *BFDPeerConfig
	GracefulRestart  bool
	RestartTime      uint32
	LocalRestarting  bool
	Families         []RouteFamily
}

// PeerState reports the observed state of one BGP peer.
type PeerState struct {
	Address       string
	AFI           string
	State         string
	Established   bool
	UpSince       int64
	BFDConfigured bool
	BFDState      string
	IPv6GRCapable bool
}

// PeerEvent reports a BGP peer FSM transition.
type PeerEvent struct {
	Address       string
	FSMState      string
	Established   bool
	IPv6GRCapable bool
	Timestamp     time.Time
}

// Status holds aggregate internal BGP speaker status.
type Status struct {
	Announcing   bool
	AnnouncingV4 bool
	AnnouncingV6 bool
	Peers        []PeerState
}

// RoutePath represents a BGP path without GoBGP types.
type RoutePath struct {
	Family           RouteFamily
	Prefix           netip.Prefix
	NextHop          netip.Addr
	PeerAddress      netip.Addr
	Best             bool
	Stale            bool
	Withdrawal       bool
	PrependASN       uint32
	PrependCount     uint8
	MED              *uint32
	LocalPreference  *uint32
	Communities      []bgpsession.Community
	LargeCommunities []bgpsession.LargeCommunity
}

// WatchHandlers receives speaker lifecycle events.
type WatchHandlers struct {
	OnPeerUpdate func(event PeerEvent)
	OnBestPath   func(paths []RoutePath)
	OnEndOfRIB   func(family RouteFamily)
}

// WatchOptions selects which speaker events to deliver.
type WatchOptions struct {
	Peer     bool
	BestPath bool
	EndOfRIB bool
}

// Server defines the narrow BGP speaker port
// implemented by backends/gobgp in production and
// fakes in tests.
type Server interface {
	Start(ctx context.Context, cfg SpeakerGlobalConfig) error
	Stop(ctx context.Context, allowGracefulRestart bool) error
	AddPeer(ctx context.Context, peer PeerConfig) error
	UpdatePeer(ctx context.Context, peer PeerConfig) error
	DeletePeer(ctx context.Context, address string) error
	ListPeers(ctx context.Context) ([]PeerState, error)
	AddPath(path RoutePath) error
	DeletePath(path RoutePath) error
	ListPaths(family RouteFamily) ([]RoutePath, error)
	Watch(ctx context.Context, handlers WatchHandlers, opts WatchOptions) error
}

// DynamicPeers is an optional extension interface for
// BGP server backends that support peer groups and
// dynamic neighbor prefixes.
type DynamicPeers interface {
	AddPeerGroup(ctx context.Context, group PeerGroupConfig) error
	UpdatePeerGroup(ctx context.Context, group PeerGroupConfig) error
	DeletePeerGroup(ctx context.Context, name string) error
	AddDynamicNeighbor(ctx context.Context, prefix netip.Prefix, group string) error
	DeleteDynamicNeighbor(ctx context.Context, prefix netip.Prefix, group string) error
}

// FIBWriter reconciles, deletes, and lists kernel routes.
type FIBWriter interface {
	ReconcileTableRoute(ctx context.Context, log *slog.Logger, route netstate.RouteSpec) error
	DeleteTableRoute(ctx context.Context, log *slog.Logger, route netstate.RouteSpec) error
	ListProtocolRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		tableID int,
		protocol int,
	) ([]netstate.CurrentRoute, error)
	ListTableRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		tableID int,
	) ([]netstate.CurrentRoute, error)
}

// RouteLookup resolves the kernel route matching a target
// IP address through an interface.
type RouteLookup interface {
	RouteMatch(
		ctx context.Context,
		log *slog.Logger,
		family string,
		target string,
		dev string,
	) (netstate.CurrentRoute, bool, error)
}

// BFDController defines BFD parameter formatting and
// alert tracking operations used by BGP orchestration.
type BFDController interface {
	FormatState(raw string) string
	PeerConfig(timers *bfd.Timers, port uint16, multihop bool) *BFDPeerConfig
	LinkLocalAddress(addr netip.Addr, iface string) netip.Addr
	EvaluateAlerts(ctx context.Context, peers []PeerState)
}
