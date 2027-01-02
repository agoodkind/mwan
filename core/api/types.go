// Package api implements the twelve MwanDaemon application handlers over
// narrow pure-Go ports without gRPC, protobuf, or Linux dependencies.
package api

import (
	"time"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
)

// BGPPeerStatus summarizes one internal BGP peer session.
type BGPPeerStatus struct {
	Address     string
	AFI         string
	State       string
	Established bool
	UpSince     int64
}

// BGPStatus summarizes default-route announcement state and BGP peers.
type BGPStatus struct {
	Announcing   bool
	AnnouncingV4 bool
	AnnouncingV6 bool
	Peers        []BGPPeerStatus
}

// BGPStatusReport is the handler response for GetBGPStatus.
type BGPStatusReport struct {
	Announcing     bool
	AnnouncingIPv4 bool
	AnnouncingIPv6 bool
	AllEstablished bool
	Peers          []BGPPeerStatus
}

// RouteChangeResult is the handler response for AnnounceRoutes and
// WithdrawRoutes.
type RouteChangeResult struct {
	Success bool
	Error   string
}

// WANStatus summarizes reachability for one WAN interface.
type WANStatus struct {
	Name          string
	LinkUp        bool
	IPv4Reachable bool
	IPv6Reachable bool
}

// HealthReport is the handler response for GetHealth.
type HealthReport struct {
	IPv4OK            bool
	IPv6OK            bool
	WANInterfaces     []WANStatus
	FailedUnits       []string
	BGPAnnouncing     bool
	BGPAllEstablished bool
}

// ProviderStatus summarizes one configured WAN provider in GetStatus.
type ProviderStatus struct {
	Name            string
	InterfaceName   string
	LinkUp          bool
	IPv4Healthy     bool
	IPv6Healthy     bool
	IPv4Eligible    bool
	IPv6Eligible    bool
	DelegatedPrefix string
	Tier            int32
	Weight          int32
}

// StatusReport is the handler response for GetStatus.
type StatusReport struct {
	Role       string
	Dataplane  string
	Forwarding forwarding.FamilyStatus
	Health     HealthReport
	Providers  []ProviderStatus
	BGP        *BGPStatusReport
}

// PingRequest configures a bounded ICMP or ICMPv6 echo probe.
type PingRequest struct {
	Target        string
	Count         int32
	Timeout       time.Duration
	BindInterface string
}

// PingResult reports the outcome of a bounded echo probe.
type PingResult struct {
	Success         bool
	PacketsReceived int32
}

// ComponentVersion identifies one installed daemon component version.
type ComponentVersion struct {
	Name        string
	Description string
	Version     string
}

// SystemInfo reports host resource usage and component versions.
type SystemInfo struct {
	Hostname         string
	UptimeSeconds    int64
	LoadAverage      string
	MemoryUsedBytes  int64
	MemoryTotalBytes int64
	DiskUsedBytes    int64
	DiskTotalBytes   int64
	Components       []ComponentVersion
}

// ConfigState reports the on-disk config manifest and loaded network hash.
type ConfigState struct {
	ConfigHash        string
	ConfigManifest    string
	LastChangeEpoch   int64
	LoadedNetworkHash string
}

// OVSRulesReport reports the active OVS bridge and installed OpenFlow rules.
type OVSRulesReport struct {
	Configured bool
	Bridge     string
	Rules      []dataplane.Rule
}

// CardMetricsReport reports the latest card and switch telemetry snapshot.
type CardMetricsReport struct {
	Configured   bool
	Available    bool
	Snapshot     *cardmetrics.Snapshot
	SnapshotJSON string
}

// EventStream receives live wanstate events until ctx completes.
type EventStream <-chan wanstate.Event
