package cardmetrics

// Collector and publisher interfaces decouple cardmetrics polling from concrete
// switch, OpenFlow, OVSDB, host, and outbound exporter implementations.
//
// Example:
//
//	A daemon entrypoint wires an OVS-DOCA metrics/show adapter into
//	ServiceConfig.SwitchTelemetry while container tests inject a dpctl adapter.

import (
	"context"

	"goodkind.io/mwan/core/ovsconfig"
)

// OpenFlowPortState records the OpenFlow 1.5 port LIVE
// state for one port.
type OpenFlowPortState struct {
	PortNo uint32
	Name   string
	Live   bool
}

// OpenFlowSample stores decoded port LIVE flags, group
// bucket stats, and per-table flow totals.
type OpenFlowSample struct {
	Ports                map[string]OpenFlowPortState
	Groups               []GroupMetric
	Tables               []TableFlowMetric
	LearnedTable6Entries uint64
	TotalFlowPackets     uint64
	TotalFlowBytes       uint64
}

// OVSDBSample contains read-only switch and interface
// state read from OVSDB.
type OVSDBSample struct {
	Bridge      string
	DatapathID  string
	OtherConfig map[string]string
	Interfaces  map[string]OVSDBInterfaceInfo
}

// OVSDBInterfaceInfo stores OVSDB Interface columns for
// one bridge port.
type OVSDBInterfaceInfo struct {
	Name       string
	Type       string
	LinkState  string
	MTU        *int
	MTURequest *int
	OFPort     *int
	BFDStatus  map[string]string
	Statistics map[string]int
	Options    map[string]string
}

// SwitchTelemetryRequest carries the active switch configuration and limits
// needed to read datapath, conntrack, and polling thread counters.
type SwitchTelemetryRequest struct {
	OVS                   *ovsconfig.Config
	ControlSocketOverride string
	ConntrackLimit        *uint32
	NATPortLimit          *uint32
}

// SwitchTelemetrySample bundles datapath, conntrack, and PMD thread readings
// produced by one SwitchTelemetrySource call.
type SwitchTelemetrySample struct {
	Datapath   *OVSDatapathMetrics
	Conntrack  *ConntrackMetrics
	PMDThreads []PMDThreadMetric
	Warnings   []string
}

// SwitchTelemetrySource reads datapath flow, offload, conntrack, and PMD
// counters from an OVS switch transport.
type SwitchTelemetrySource interface {
	CollectSwitchTelemetry(
		ctx context.Context,
		req SwitchTelemetryRequest,
	) (*SwitchTelemetrySample, error)
}

// SwitchTelemetrySourceFunc adapts a plain function to SwitchTelemetrySource.
type SwitchTelemetrySourceFunc func(ctx context.Context, req SwitchTelemetryRequest) (
	*SwitchTelemetrySample,
	error,
)

// CollectSwitchTelemetry reads switch counters through the wrapped function.
//
// The adapter lets callers supply a plain function as a SwitchTelemetrySource
// without defining a separate struct type.
//
// Example:
//
//	Input:  SwitchTelemetryRequest targeting bridge br-wan
//	Output: SwitchTelemetrySample with datapath, conntrack, and PMD counters
func (f SwitchTelemetrySourceFunc) CollectSwitchTelemetry(
	ctx context.Context,
	req SwitchTelemetryRequest,
) (*SwitchTelemetrySample, error) {
	return f(ctx, req)
}

// OpenFlowSource reads OpenFlow port state, group counters, table totals, and
// learned rule counts from a bridge management socket.
type OpenFlowSource interface {
	CollectOpenFlow(ctx context.Context, socket, bridgeDPID string) (*OpenFlowSample, error)
}

// OpenFlowSourceFunc adapts a plain function to OpenFlowSource.
type OpenFlowSourceFunc func(ctx context.Context, socket, bridgeDPID string) (
	*OpenFlowSample,
	error,
)

// CollectOpenFlow reads OpenFlow counters through the wrapped function.
//
// The adapter lets callers supply a plain function as an OpenFlowSource
// without defining a separate struct type.
//
// Example:
//
//	Input:  OpenFlow socket path and bridge datapath ID
//	Output: OpenFlowSample with port, group, and table counts
func (f OpenFlowSourceFunc) CollectOpenFlow(
	ctx context.Context,
	socket string,
	bridgeDPID string,
) (*OpenFlowSample, error) {
	return f(ctx, socket, bridgeDPID)
}

// OVSDBSource reads bridge metadata, other_config, and interface status from
// an OVSDB server socket.
type OVSDBSource interface {
	CollectOVSDB(ctx context.Context, socket, bridge string) (*OVSDBSample, error)
}

// OVSDBSourceFunc adapts a plain function to OVSDBSource.
type OVSDBSourceFunc func(ctx context.Context, socket, bridge string) (*OVSDBSample, error)

// CollectOVSDB reads OVSDB bridge state through the wrapped function.
//
// The adapter lets callers supply a plain function as an OVSDBSource without
// defining a separate struct type.
//
// Example:
//
//	Input:  OVSDB socket path and bridge name br-wan
//	Output: OVSDBSample with datapath ID, other_config, and interface states
func (f OVSDBSourceFunc) CollectOVSDB(
	ctx context.Context,
	socket string,
	bridge string,
) (*OVSDBSample, error) {
	return f(ctx, socket, bridge)
}

// HostSource reads kernel network interface, devlink, DPDK, and host CPU or
// thermal telemetry.
type HostSource interface {
	CollectHost(ctx context.Context, cfg HostCollectorConfig) HostSample
}

// HostSourceFunc adapts a plain function to HostSource.
type HostSourceFunc func(ctx context.Context, cfg HostCollectorConfig) HostSample

// CollectHost gathers host counters through the wrapped function.
//
// The adapter lets callers inject a plain function as a HostSource without
// defining a separate wrapper type.
//
// Example:
//
//	Input:  HostCollectorConfig with physical port p0
//	Output: HostSample containing port and CPU counters
func (f HostSourceFunc) CollectHost(ctx context.Context, cfg HostCollectorConfig) HostSample {
	return f(ctx, cfg)
}

// SnapshotPublisher receives each completed telemetry Snapshot for export to
// an external system such as OTLP or Prometheus.
type SnapshotPublisher interface {
	Publish(ctx context.Context, snap Snapshot) error
}

// SnapshotPublisherFunc adapts a plain function to SnapshotPublisher.
type SnapshotPublisherFunc func(ctx context.Context, snap Snapshot) error

// Publish delivers snap to the wrapped publisher function.
//
// The adapter lets callers pass a plain closure wherever a SnapshotPublisher
// is expected without defining a separate struct type.
//
// Example:
//
//	Input:  Snapshot with sample sequence 1
//	Output: nil error when exportFn delivers the snapshot
func (f SnapshotPublisherFunc) Publish(ctx context.Context, snap Snapshot) error {
	return f(ctx, snap)
}
