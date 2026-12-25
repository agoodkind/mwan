// Package bgp runs mwan's GoBGP speaker and reads its forwarding table.
// GoBGP advertises gateway prefixes to downstream routers. A downstream
// router uses these advertisements to select a next hop.
//
// Package config reads TOML and passes BGP settings to package bgp through
// speaker-specific configuration types.
package bgp

import (
	"net/netip"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

// Config holds BGP speaker configuration.
type Config struct {
	Enabled          bool
	RequireReady     bool
	ASN              uint32
	RouterID         string
	NextHopV6        string // IPv6 next-hop for announced IPv6 routes (e.g. "3d06:bad:b01:fe::3")
	KeepaliveSeconds uint32
	HoldSeconds      uint32
	ListenPort       int32

	Neighbors               []NeighborConfig
	NeighborsV6             []NeighborConfig
	DynamicNeighborPrefixes []netip.Prefix
	DynamicBFD              *bfd.Timers
	LearnedRouteIface       string

	Announce AnnounceConfig

	GracefulRestart     GracefulRestartConfig
	PreservedForwarding forwarding.State
}

// GracefulRestartConfig mirrors config.BGPGracefulRestart on the speaker
// side. The speaker uses these fields when building the GoBGP API requests
// for StartBgp, AddPeer, and StopBgp so the GR capability is negotiated
// with each peer per RFC 4724.
type GracefulRestartConfig struct {
	Enabled             bool
	RestartTime         uint32
	NotificationEnabled bool
}

// NeighborConfig identifies a single BGP peer.
type NeighborConfig struct {
	Address   string
	Interface string
	BFD       *bfd.Timers
}

// AnnounceConfig specifies prefixes to originate.
type AnnounceConfig struct {
	IPv4 []string
	IPv6 []string
}
