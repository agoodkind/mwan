package api

import (
	"context"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
)

// StatusReader exposes live daemon state, forwarding readiness, dataplane
// identity, and event subscription.
type StatusReader interface {
	Snapshot() (wanstate.Snapshot, bool)
	ForwardingStatus() forwarding.FamilyStatus
	DataplaneName() string
	SubscribeEvents() (<-chan wanstate.Event, func())
}

// BGPController isolates application handlers from the concrete BGP speaker.
type BGPController interface {
	Status(ctx context.Context) BGPStatus
	IsEstablished(ctx context.Context) bool
	AnnounceDefault() error
	WithdrawDefault() error
	SetDefaultAnnouncements(ipv4, ipv6 bool) error
	ReconcileForwarding(ctx context.Context, ipv4, ipv6 forwarding.Status) error
}

// MetricsReader reads card-metrics configuration state and snapshots.
type MetricsReader interface {
	CardMetricsConfigured() bool
	CardMetricsSnapshot() *cardmetrics.Snapshot
}

// RuleInspector reads installed OpenFlow rules from a dataplane when
// supported.
type RuleInspector interface {
	ReadRules(
		ctx context.Context,
	) (configured bool, bridge string, rules []dataplane.Rule, err error)
}

// Pinger executes bounded ICMP or ICMPv6 echo probes.
type Pinger interface {
	Ping(ctx context.Context, req PingRequest) (PingResult, error)
}

// SystemInfoReader reads host uptime, load, memory, disk, and component
// versions.
type SystemInfoReader interface {
	ReadSystemInfo(ctx context.Context) (SystemInfo, error)
}

// ConfigManifestReader reads configuration file hashes and manifests.
type ConfigManifestReader interface {
	ReadConfigState(ctx context.Context) ConfigState
}

// UnitStatusReader reports failed host service units for health checks.
type UnitStatusReader interface {
	FailedUnits(ctx context.Context) ([]string, error)
}
