// Package cardmetrics collects native card, switch, offload, and daemon
// counters from Linux kernel interfaces, devlink netlink, DPDK telemetry,
// OVSDB, OpenFlow, netfilter conntrack, and GoBGP without invoking external
// commands.
//
// Example:
//
//	Input:  OVS bridge br-wan with physical ports p0 and p1 at 1000 ms interval
//	Output: Snapshot containing per-port traffic, drops, chip OOB, firmware, and alerts
package cardmetrics

import (
	"time"
)

const percentScale = 100

// MetricStatus indicates whether a summary metric came from a real
// measurement, was not measured during this sample, or is not configured.
type MetricStatus string

const (
	// MetricStatusNotMeasured indicates that the collector did not produce a
	// measurement for this metric during the sample.
	MetricStatusNotMeasured MetricStatus = "not_measured"
	// MetricStatusMeasured indicates that Value holds a real measurement.
	MetricStatusMeasured MetricStatus = "measured"
	// MetricStatusNotConfigured indicates that the metric's prerequisite
	// configuration (such as conntrack-limit) is absent.
	MetricStatusNotConfigured MetricStatus = "not_configured"
)

// MeasuredValue pairs an optional scalar measurement with its explicit
// availability status so missing or failed reads are never reported as zero.
type MeasuredValue[T uint64 | uint32 | uint8 | int32] struct {
	Status MetricStatus `json:"status"`
	Value  *T           `json:"value,omitempty"`
}

// Measured returns a MeasuredValue carrying a real measured value so callers
// and alert evaluators can distinguish a true zero from missing data.
//
// Example:
//
//	JSON output for value 42: {"status":"measured","value":42}
func Measured[T uint64 | uint32 | uint8 | int32](value T) MeasuredValue[T] {
	return MeasuredValue[T]{
		Status: MetricStatusMeasured,
		Value:  new(value),
	}
}

// NotMeasured returns a MeasuredValue whose collector did not produce data.
//
// Example:
//
//	JSON output when collector failed: {"status":"not_measured"}
func NotMeasured[T uint64 | uint32 | uint8 | int32]() MeasuredValue[T] {
	return MeasuredValue[T]{
		Status: MetricStatusNotMeasured,
		Value:  nil,
	}
}

// NotConfigured returns a MeasuredValue whose configuration prerequisite is
// absent.
//
// Example:
//
//	JSON output when conntrack-limit is unset: {"status":"not_configured"}
func NotConfigured[T uint64 | uint32 | uint8 | int32]() MeasuredValue[T] {
	return MeasuredValue[T]{
		Status: MetricStatusNotConfigured,
		Value:  nil,
	}
}

// IsMeasured reports whether m carries a real measurement from a collector.
//
// Callers check IsMeasured before evaluating alert thresholds or publishing
// operational YANG leaves so unmeasured metrics are never treated as zero.
//
// Example:
//
//	Input:  {"status":"not_measured"} vs {"status":"measured","value":0}
//	Output: false for not_measured, true for measured zero
func (m MeasuredValue[T]) IsMeasured() bool {
	return m.Status == MetricStatusMeasured && m.Value != nil
}

// ValueOrZero returns the measured value, or the zero value of T when m was
// not measured.
//
// Protobuf scalar encoders use ValueOrZero when projecting Summary fields into
// wire messages that lack optional presence bits.
//
// Example:
//
//	Input:  {"status":"measured","value":7} vs {"status":"not_measured"}
//	Output: 7 for measured, 0 for not_measured
func (m MeasuredValue[T]) ValueOrZero() T {
	if !m.IsMeasured() {
		var zero T

		return zero
	}

	return *m.Value
}

// Snapshot captures one point-in-time telemetry sample across all native
// structured-API metric sources on an OVS gateway.
type Snapshot struct {
	CollectedAt     time.Time         `json:"collected_at"`
	Bridge          string            `json:"bridge"`
	IntervalMillis  uint32            `json:"interval_millis"`
	SampleSequence  uint64            `json:"sample_sequence"`
	Ports           []PortMetrics     `json:"ports,omitempty"`
	Chips           []ChipMetrics     `json:"chips,omitempty"`
	DPDK            *DPDKMetrics      `json:"dpdk,omitempty"`
	OVS             *OVSSwitchMetrics `json:"ovs,omitempty"`
	Conntrack       *ConntrackMetrics `json:"conntrack,omitempty"`
	BGP             *BGPMetrics       `json:"bgp,omitempty"`
	Runtime         *RuntimeMetrics   `json:"runtime,omitempty"`
	Host            *HostMetrics      `json:"host,omitempty"`
	Summary         Summary           `json:"summary"`
	ActiveAlerts    []string          `json:"active_alerts,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
	CollectorErrors map[string]string `json:"collector_errors,omitempty"`
}

// Summary contains scalar rollups mirrored into the YANG card-metrics
// container and the GetCardMetrics gRPC response. Every field carries explicit
// measurement availability so missing data is never reported as zero.
type Summary struct {
	ChipInternalOOBTotal       MeasuredValue[uint64] `json:"chip_internal_oob_total"`
	ChipInternalOOBPerSec      MeasuredValue[uint64] `json:"chip_internal_oob_per_sec"`
	HairpinOOBTotal            MeasuredValue[uint64] `json:"hairpin_oob_total"`
	DPFlowsTotal               MeasuredValue[uint64] `json:"dp_flows_total"`
	DPFlowsOffloaded           MeasuredValue[uint64] `json:"dp_flows_offloaded"`
	DPFlowsSoftware            MeasuredValue[uint64] `json:"dp_flows_software"`
	SWPacketsPerSec            MeasuredValue[uint64] `json:"sw_packets_per_sec"`
	ChipSharePercent           MeasuredValue[uint8]  `json:"chip_share_percent"`
	StuckDropFlows             MeasuredValue[uint32] `json:"stuck_drop_flows"`
	ConntrackTotal             MeasuredValue[uint64] `json:"conntrack_total"`
	ConntrackIPv6Destinations  MeasuredValue[uint32] `json:"conntrack_ipv6_destinations"`
	LearnedTable6Entries       MeasuredValue[uint64] `json:"learned_table6_entries"`
	RevFlowTablePerSec         MeasuredValue[uint64] `json:"rev_flow_table_per_sec"`
	Table0RefreshesPerMin      MeasuredValue[uint64] `json:"table0_refreshes_per_min"`
	OVSPID                     MeasuredValue[uint32] `json:"ovs_pid"`
	OVSRestarts                MeasuredValue[uint64] `json:"ovs_restarts"`
	OVSUptimeSeconds           MeasuredValue[uint64] `json:"ovs_uptime_seconds"`
	TemperatureMillicelsius    MeasuredValue[int32]  `json:"temperature_millicelsius"`
	IntervalCardDrops          MeasuredValue[uint64] `json:"interval_card_drops"`
	ConntrackUtilizationPct    MeasuredValue[uint8]  `json:"conntrack_utilization_percent"`
	SoftwareFallbackPercentVal MeasuredValue[uint8]  `json:"software_fallback_percent"`
}

// PortMetrics combines kernel ethtool, OVSDB, and OpenFlow counters for one
// physical, representor, tunnel, or local Sub-Function network interface.
type PortMetrics struct {
	HasPhysicalRX        bool              `json:"-"`
	Name                 string            `json:"name"`
	Kind                 string            `json:"kind"`
	PCIAddress           string            `json:"pci_address,omitempty"`
	PCISlot              string            `json:"pci_slot,omitempty"`
	LinkDetected         *bool             `json:"link_detected,omitempty"`
	OVSLinkState         string            `json:"ovs_link_state,omitempty"`
	OpenFlowLive         *bool             `json:"openflow_live,omitempty"`
	SpeedMbps            *uint32           `json:"speed_mbps,omitempty"`
	Duplex               string            `json:"duplex,omitempty"`
	FECMode              string            `json:"fec_mode,omitempty"`
	MTU                  *int              `json:"mtu,omitempty"`
	MTURequest           *int              `json:"mtu_request,omitempty"`
	DPDKMTU              *uint32           `json:"dpdk_mtu,omitempty"`
	RXPacketsPhy         uint64            `json:"rx_packets_phy"`
	TXPacketsPhy         uint64            `json:"tx_packets_phy"`
	RXBytesPhy           uint64            `json:"rx_bytes_phy"`
	TXBytesPhy           uint64            `json:"tx_bytes_phy"`
	RXDiscardsPhy        uint64            `json:"rx_discards_phy"`
	TXDiscardsPhy        uint64            `json:"tx_discards_phy"`
	RXOutOfBuffer        uint64            `json:"rx_out_of_buffer"`
	RXSteerMissedPackets uint64            `json:"rx_steer_missed_packets"`
	TXQueueDrops         uint64            `json:"tx_queue_drops"`
	OversizeDrops        uint64            `json:"oversize_drops"`
	RXPauseCtrlPhy       uint64            `json:"rx_pause_ctrl_phy"`
	TXPauseCtrlPhy       uint64            `json:"tx_pause_ctrl_phy"`
	RXMACControlPhy      uint64            `json:"rx_mac_control_phy"`
	TXMACControlPhy      uint64            `json:"tx_mac_control_phy"`
	RXRingPending        *uint32           `json:"rx_ring_pending,omitempty"`
	RXRingMax            *uint32           `json:"rx_ring_max,omitempty"`
	TXRingPending        *uint32           `json:"tx_ring_pending,omitempty"`
	TXRingMax            *uint32           `json:"tx_ring_max,omitempty"`
	BFDStatus            map[string]string `json:"bfd_status,omitempty"`
	OVSStatistics        map[string]int    `json:"ovs_statistics,omitempty"`
}

// ChipMetrics records chip-wide counters deduplicated once per physical PCI
// slot so multi-port devices never sum shared counters across ports.
type ChipMetrics struct {
	PCISlot             string `json:"pci_slot"`
	PCIAddress          string `json:"pci_address"`
	DevInternalQueueOOB uint64 `json:"dev_internal_queue_oob"`
	HasInternalQueueOOB bool   `json:"has_internal_queue_oob"`
	ESWMultiport        *bool  `json:"esw_multiport,omitempty"`
	DriverName          string `json:"driver_name,omitempty"`
	RunningFirmware     string `json:"running_firmware,omitempty"`
	StoredFirmware      string `json:"stored_firmware,omitempty"`
	FirmwareMismatch    bool   `json:"firmware_mismatch"`
	HairpinOutOfBuffer  uint64 `json:"hairpin_out_of_buffer"`
	HasHairpinOutOfBuf  bool   `json:"has_hairpin_out_of_buffer"`
}

// DPDKMetrics stores port, xstats, descriptor, and heap data read from the
// optional DPDK telemetry v2 Unix socket.
type DPDKMetrics struct {
	SocketPath string           `json:"socket_path"`
	Version    string           `json:"version,omitempty"`
	PID        int              `json:"pid,omitempty"`
	Ports      []DPDKPortMetric `json:"ports,omitempty"`
	Heaps      []DPDKHeapMetric `json:"heaps,omitempty"`
}

// DPDKPortMetric holds one DPDK ethdev port's telemetry counters and queue
// descriptor counts.
type DPDKPortMetric struct {
	PortID             int    `json:"port_id"`
	Name               string `json:"name,omitempty"`
	MTU                uint32 `json:"mtu,omitempty"`
	IPackets           uint64 `json:"ipackets"`
	OPackets           uint64 `json:"opackets"`
	IBytes             uint64 `json:"ibytes"`
	OBytes             uint64 `json:"obytes"`
	IMissed            uint64 `json:"imissed"`
	OErrors            uint64 `json:"oerrors"`
	RXOutOfBuffer      uint64 `json:"rx_out_of_buffer"`
	RXPhyDiscardPkts   uint64 `json:"rx_phy_discard_packets"`
	TXPhyDiscardPkts   uint64 `json:"tx_phy_discard_packets"`
	HairpinOutOfBuffer uint64 `json:"hairpin_out_of_buffer"`
	RXDescriptors      uint32 `json:"rx_descriptors,omitempty"`
	TXDescriptors      uint32 `json:"tx_descriptors,omitempty"`
}

// DPDKHeapMetric reports EAL hugepage heap totals from /eal/heap_info.
type DPDKHeapMetric struct {
	HeapID     int    `json:"heap_id"`
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	AllocBytes uint64 `json:"alloc_bytes"`
}

// OffloadStats counts hardware entries and tracked connections separately.
// A single connection can require several hardware entries.
type OffloadStats struct {
	Inserted       uint64 `json:"inserted"`
	Pending        uint64 `json:"pending"`
	Bidirectional  uint64 `json:"bidirectional"`
	Unidirectional uint64 `json:"unidirectional"`
}

// OVSDatapathMetrics records OVS datapath flow counts, software vs offloaded
// packet sums, stuck drop flows, and revalidator flow-table churn counters
// read from the ovs-vswitchd control socket.
type OVSDatapathMetrics struct {
	AggregateOnly             bool          `json:"aggregate_only,omitempty"`
	Offload                   *OffloadStats `json:"offload,omitempty"`
	EstimatedOffloadedPackets uint64        `json:"estimated_offloaded_packets,omitempty"`
	FlowsTotal                uint64        `json:"flows_total"`
	FlowsOffloaded            uint64        `json:"flows_offloaded,omitempty"`
	FlowsSoftware             uint64        `json:"flows_software,omitempty"`
	SoftwarePackets           uint64        `json:"software_packets"`
	OffloadedPackets          uint64        `json:"offloaded_packets,omitempty"`
	StuckDropFlows            uint32        `json:"stuck_drop_flows,omitempty"`
	RevFlowTable              *uint64       `json:"rev_flow_table,omitempty"`
}

// PMDThreadMetric records per-core DPDK/DOCA poll-mode driver (PMD) packet
// and cycle counters from ovs-vswitchd dpif-netdev/pmd-stats-show.
type PMDThreadMetric struct {
	NUMAID            int     `json:"numa_id"`
	CoreID            int     `json:"core_id"`
	PacketsReceived   uint64  `json:"packets_received"`
	IdleCycles        uint64  `json:"idle_cycles"`
	ProcessingCycles  uint64  `json:"processing_cycles"`
	ProcessingPercent float64 `json:"processing_percent"`
	IdlePollPercent   float64 `json:"idle_poll_percent"`
}

// OVSSwitchMetrics records structured OVSDB, OpenFlow 1.5, and OVS datapath
// switch state.
type OVSSwitchMetrics struct {
	Bridge               string              `json:"bridge"`
	OtherConfig          map[string]string   `json:"other_config,omitempty"`
	Groups               []GroupMetric       `json:"groups,omitempty"`
	Tables               []TableFlowMetric   `json:"tables,omitempty"`
	TableTotalsOnly      bool                `json:"table_totals_only,omitempty"`
	OpenFlowCollected    bool                `json:"openflow_collected,omitempty"`
	LearnedTable6Entries uint64              `json:"learned_table6_entries,omitempty"`
	TotalFlowPackets     uint64              `json:"total_flow_packets,omitempty"`
	TotalFlowBytes       uint64              `json:"total_flow_bytes,omitempty"`
	Datapath             *OVSDatapathMetrics `json:"datapath,omitempty"`
	PMDThreads           []PMDThreadMetric   `json:"pmd_threads,omitempty"`
	CTCleanCPUTicks      uint64              `json:"ct_clean_cpu_ticks"`
	CTCleanCPUPercent    float64             `json:"ct_clean_cpu_percent"`
}

// GroupMetric reports per-bucket counters and empty-group detection for one
// OpenFlow group.
type GroupMetric struct {
	GroupID      uint32               `json:"group_id"`
	Empty        bool                 `json:"empty"`
	PacketCount  uint64               `json:"packet_count"`
	ByteCount    uint64               `json:"byte_count"`
	BucketCounts []GroupBucketCounter `json:"buckets,omitempty"`
}

// GroupBucketCounter holds packet and byte counters for one OpenFlow bucket.
type GroupBucketCounter struct {
	Index       int    `json:"index"`
	PacketCount uint64 `json:"packet_count"`
	ByteCount   uint64 `json:"byte_count"`
}

// TableFlowMetric reports OpenFlow rule counts and packet totals per table.
type TableFlowMetric struct {
	TableID     uint8  `json:"table_id"`
	FlowCount   uint64 `json:"flow_count"`
	PacketCount uint64 `json:"packet_count"`
	ByteCount   uint64 `json:"byte_count"`
}

// ConntrackMetrics records Linux netfilter connection tracking totals per
// address family, zone, distinct IPv6 destination, and NAT port pool usage.
type ConntrackMetrics struct {
	AggregateOnly     bool                  `json:"aggregate_only,omitempty"`
	Total             uint64                `json:"total"`
	IPv4Count         uint64                `json:"ipv4_count,omitempty"`
	IPv6Count         uint64                `json:"ipv6_count,omitempty"`
	IPv6Destinations  uint32                `json:"ipv6_destinations,omitempty"`
	UniqueNATPorts    uint32                `json:"unique_nat_ports,omitempty"`
	NATPortLimit      *uint32               `json:"nat_port_limit,omitempty"`
	ConfiguredLimit   *uint32               `json:"configured_limit,omitempty"`
	Zones             []ConntrackZoneMetric `json:"zones,omitempty"`
	NATPortsByAddress []NATPoolMetric       `json:"nat_ports_by_address,omitempty"`
}

// ConntrackZoneMetric reports tracked connection counts for one conntrack zone.
type ConntrackZoneMetric struct {
	Zone      uint16 `json:"zone"`
	IPv4Count uint64 `json:"ipv4_count"`
	IPv6Count uint64 `json:"ipv6_count"`
}

// NATPoolMetric reports unique translated source ports for one NAT address.
type NATPoolMetric struct {
	Address     string `json:"address"`
	UniquePorts uint32 `json:"unique_ports"`
	Limit       uint32 `json:"limit,omitempty"`
}

// BGPMetrics stores in-process GoBGP peer counters, advertised route presence,
// unknown-peer BFD counters, and interface address readiness at session start.
type BGPMetrics struct {
	UnknownPeerBFD uint64          `json:"unknown_peer_bfd"`
	Peers          []BGPPeerMetric `json:"peers,omitempty"`
}

// BGPPeerMetric records counters for one GoBGP peer session.
type BGPPeerMetric struct {
	Address          string `json:"address"`
	SessionState     string `json:"session_state"`
	Established      bool   `json:"established"`
	Flops            uint32 `json:"flops"`
	WithdrawalsSent  uint64 `json:"withdrawals_sent"`
	WithdrawalsRecv  uint64 `json:"withdrawals_recv"`
	HoldExpiries     uint64 `json:"hold_expiries"`
	AdvertisedRoutes uint32 `json:"advertised_routes"`
	BFDTxPackets     uint64 `json:"bfd_tx_packets"`
	BFDRxPackets     uint64 `json:"bfd_rx_packets"`
	DisconnectReason string `json:"disconnect_reason,omitempty"`
}

// RuntimeMetrics records in-process mwan apply, rollback, readback, monitor,
// and health readiness measurements.
type RuntimeMetrics struct {
	ExpectedRules           uint64                     `json:"expected_rules"`
	InstalledRules          uint64                     `json:"installed_rules"`
	LastApplyDurationMillis int64                      `json:"last_apply_duration_millis"`
	LastRollbackMillis      int64                      `json:"last_rollback_duration_millis"`
	LastGroupUpdateMillis   int64                      `json:"last_group_update_millis"`
	LastOpenFlowReadMillis  int64                      `json:"last_openflow_read_millis"`
	Table0RefreshCount      uint64                     `json:"table0_refresh_count"`
	OVSDBMonitorErrors      uint64                     `json:"ovsdb_monitor_errors"`
	OVSDBReconnects         uint64                     `json:"ovsdb_reconnects"`
	OpenFlowMonitorErrors   uint64                     `json:"openflow_monitor_errors"`
	OpenFlowReconnects      uint64                     `json:"openflow_reconnects"`
	HealthReadiness         []InterfaceReadinessMetric `json:"health_readiness,omitempty"`
}

// InterfaceReadinessMetric records the gap between interface readiness and
// the first health probe, plus IPv4 and IPv6 address state at BGP/BFD start.
type InterfaceReadinessMetric struct {
	Interface          string `json:"interface"`
	ReadyBeforeProbeMS int64  `json:"ready_before_probe_millis"`
	IPv4PresentAtStart bool   `json:"ipv4_present_at_start"`
	IPv6PresentAtStart bool   `json:"ipv6_present_at_start"`
	IPv6Tentative      bool   `json:"ipv6_tentative"`
}

// HostMetrics records Linux card Arm CPU usage, chip temperature, RAM,
// hugepages, and ovs-vswitchd process status.
type HostMetrics struct {
	CPUCores                []CoreCPUMetric `json:"cpu_cores,omitempty"`
	TemperatureMillicelsius *int32          `json:"temperature_millicelsius,omitempty"`
	TemperatureSource       string          `json:"temperature_source,omitempty"`
	MemoryTotalBytes        uint64          `json:"memory_total_bytes"`
	MemoryUsedBytes         uint64          `json:"memory_used_bytes"`
	HugePagesTotal          uint64          `json:"hugepages_total"`
	HugePagesFree           uint64          `json:"hugepages_free"`
	HugePagesReserved       uint64          `json:"hugepages_reserved"`
	HugePageSizeKiB         uint64          `json:"hugepage_size_kib"`
	OVSPID                  uint32          `json:"ovs_pid"`
	OVSRestarts             uint64          `json:"ovs_restarts"`
	OVSUptimeSeconds        uint64          `json:"ovs_uptime_seconds"`
	OVSStartAttempts        uint64          `json:"ovs_start_attempts"`
	CTCleanCPUTicks         uint64          `json:"ct_clean_cpu_ticks"`
	CTCleanCPUPercent       float64         `json:"ct_clean_cpu_percent"`
}

// ProcMeminfo stores Linux /proc/meminfo RAM and hugepage counters.
type ProcMeminfo struct {
	MemoryTotalBytes  uint64
	MemoryUsedBytes   uint64
	HugePagesTotal    uint64
	HugePagesFree     uint64
	HugePagesReserved uint64
	HugePageSizeKiB   uint64
}

// CoreCPUMetric reports one Arm CPU core's jiffies and busy percentage.
type CoreCPUMetric struct {
	Core        string  `json:"core"`
	BusyPercent float64 `json:"busy_percent"`
	TotalTicks  uint64  `json:"total_ticks"`
	IdleTicks   uint64  `json:"idle_ticks"`
}

// HostPortTarget identifies one Linux network interface to query with ethtool
// and devlink.
type HostPortTarget struct {
	Name        string
	Kind        string
	DPDKDevArgs string
}

// HostCollectorConfig lists interfaces and optional socket or sysfs paths for
// one native host-side collection pass.
type HostCollectorConfig struct {
	Ports               []HostPortTarget
	LocalInterfaces     []string
	DPDKTelemetrySocket string
	HwmonTempPath       string
}

// HostSample contains the results from one native host collection pass.
type HostSample struct {
	Ports    []PortMetrics
	Chips    []ChipMetrics
	DPDK     *DPDKMetrics
	Host     *HostMetrics
	Warnings []string
}

// ComputeDelta calculates a monotonic counter delta from prev to curr,
// returning zero when a driver or process restart resets the counter.
//
// Example:
//
//	Input:  prev 1000, curr 1250
//	Output: 250
func ComputeDelta(prev, curr uint64) uint64 {
	if curr < prev {
		return 0
	}

	return curr - prev
}

func newUnmeasuredSummary() Summary {
	return Summary{
		ChipInternalOOBTotal:       NotMeasured[uint64](),
		ChipInternalOOBPerSec:      NotMeasured[uint64](),
		HairpinOOBTotal:            NotMeasured[uint64](),
		DPFlowsTotal:               NotMeasured[uint64](),
		DPFlowsOffloaded:           NotMeasured[uint64](),
		DPFlowsSoftware:            NotMeasured[uint64](),
		SWPacketsPerSec:            NotMeasured[uint64](),
		ChipSharePercent:           NotMeasured[uint8](),
		StuckDropFlows:             NotMeasured[uint32](),
		ConntrackTotal:             NotMeasured[uint64](),
		ConntrackIPv6Destinations:  NotMeasured[uint32](),
		LearnedTable6Entries:       NotMeasured[uint64](),
		RevFlowTablePerSec:         NotMeasured[uint64](),
		Table0RefreshesPerMin:      NotMeasured[uint64](),
		OVSPID:                     NotMeasured[uint32](),
		OVSRestarts:                NotMeasured[uint64](),
		OVSUptimeSeconds:           NotMeasured[uint64](),
		TemperatureMillicelsius:    NotMeasured[int32](),
		IntervalCardDrops:          NotMeasured[uint64](),
		ConntrackUtilizationPct:    NotMeasured[uint8](),
		SoftwareFallbackPercentVal: NotMeasured[uint8](),
	}
}

// BuildSummary derives scalar summary counters and per-second rates for curr
// using prev and elapsed when a previous sample is available.
//
// Every metric starts as NotMeasured and transitions to Measured only when its
// collector produced real data for this sample (or NotConfigured when a
// required configuration limit is absent).
//
// Example:
//
//	Input:  current Snapshot with 520 chip OOB, previous Snapshot with 500, elapsed 2s
//	Output: Summary with ChipInternalOOBTotal Measured(520) and ChipInternalOOBPerSec Measured(10)
func BuildSummary(curr, prev *Snapshot, elapsed time.Duration) Summary {
	out := newUnmeasuredSummary()
	if curr == nil {
		return out
	}

	applyChipSummary(&out, curr, prev, elapsed)
	applyHostSummary(&out, curr)
	applyOVSSummary(&out, curr, prev, elapsed)
	applyConntrackSummary(&out, curr)

	if prev != nil {
		if drops, measured := computeIntervalCardDrops(prev, curr); measured {
			out.IntervalCardDrops = Measured(drops)
		}

		if elapsed > 0 && curr.Runtime != nil && prev.Runtime != nil {
			refDelta := ComputeDelta(
				prev.Runtime.Table0RefreshCount,
				curr.Runtime.Table0RefreshCount,
			)
			out.Table0RefreshesPerMin = Measured(
				uint64(float64(refDelta) * 60.0 / elapsed.Seconds()),
			)
		}
	}

	return out
}

func applyChipSummary(out *Summary, curr, prev *Snapshot, elapsed time.Duration) {
	var oobTotal uint64
	var hasOOB bool
	var hairpinTotal uint64
	var hasHairpin bool

	for _, chip := range curr.Chips {
		if chip.HasInternalQueueOOB {
			oobTotal += chip.DevInternalQueueOOB
			hasOOB = true
		}

		if chip.HasHairpinOutOfBuf {
			hairpinTotal += chip.HairpinOutOfBuffer
			hasHairpin = true
		}
	}

	if hasOOB {
		out.ChipInternalOOBTotal = Measured(oobTotal)
		if prev != nil && prev.Summary.ChipInternalOOBTotal.IsMeasured() && elapsed > 0 {
			oobDelta := ComputeDelta(prev.Summary.ChipInternalOOBTotal.ValueOrZero(), oobTotal)
			out.ChipInternalOOBPerSec = Measured(uint64(float64(oobDelta) / elapsed.Seconds()))
		}
	}

	if hasHairpin {
		out.HairpinOOBTotal = Measured(hairpinTotal)
	}
}

func applyHostSummary(out *Summary, curr *Snapshot) {
	if curr.Host == nil {
		return
	}

	if curr.Host.OVSPID > 0 {
		out.OVSPID = Measured(curr.Host.OVSPID)
		out.OVSRestarts = Measured(curr.Host.OVSRestarts)
		out.OVSUptimeSeconds = Measured(curr.Host.OVSUptimeSeconds)
	}

	if curr.Host.TemperatureMillicelsius != nil {
		out.TemperatureMillicelsius = Measured(*curr.Host.TemperatureMillicelsius)
	}
}

func applyOVSSummary(out *Summary, curr, prev *Snapshot, elapsed time.Duration) {
	if curr.OVS == nil {
		return
	}

	if curr.OVS.OpenFlowCollected && !curr.OVS.TableTotalsOnly {
		out.LearnedTable6Entries = Measured(curr.OVS.LearnedTable6Entries)
	}

	datapath := curr.OVS.Datapath
	if datapath == nil {
		return
	}

	out.DPFlowsTotal = Measured(datapath.FlowsTotal)
	if !datapath.AggregateOnly {
		out.DPFlowsOffloaded = Measured(datapath.FlowsOffloaded)
		out.DPFlowsSoftware = Measured(datapath.FlowsSoftware)
		out.StuckDropFlows = Measured(datapath.StuckDropFlows)
	}

	if prev == nil || prev.OVS == nil || prev.OVS.Datapath == nil || elapsed <= 0 {
		return
	}

	prevDatapath := prev.OVS.Datapath
	seconds := elapsed.Seconds()

	applyPacketRates(out, curr, prev, seconds)

	if datapath.RevFlowTable != nil && prevDatapath.RevFlowTable != nil {
		revDelta := ComputeDelta(*prevDatapath.RevFlowTable, *datapath.RevFlowTable)
		out.RevFlowTablePerSec = Measured(uint64(float64(revDelta) / seconds))
	}
}

func applyConntrackSummary(out *Summary, curr *Snapshot) {
	if curr.Conntrack == nil {
		return
	}

	out.ConntrackTotal = Measured(curr.Conntrack.Total)
	if !curr.Conntrack.AggregateOnly || curr.Conntrack.Total == 0 {
		out.ConntrackIPv6Destinations = Measured(curr.Conntrack.IPv6Destinations)
	}

	if curr.Conntrack.ConfiguredLimit == nil || *curr.Conntrack.ConfiguredLimit == 0 {
		out.ConntrackUtilizationPct = NotConfigured[uint8]()

		return
	}

	pct := min(
		(curr.Conntrack.Total*percentScale)/uint64(*curr.Conntrack.ConfiguredLimit),
		percentScale,
	)
	out.ConntrackUtilizationPct = Measured(uint8(pct))
}

func computeIntervalPortRXPackets(prev, curr *Snapshot) (uint64, bool) {
	var total uint64
	var measured bool

	prevPorts := make(map[string]PortMetrics, len(prev.Ports))
	for _, port := range prev.Ports {
		prevPorts[port.Name] = port
	}

	for _, port := range curr.Ports {
		old, found := prevPorts[port.Name]
		if !found {
			continue
		}

		measured = true
		total += ComputeDelta(old.RXPacketsPhy, port.RXPacketsPhy)
	}

	if total == 0 && curr.DPDK != nil && prev.DPDK != nil {
		prevDPDK := make(map[int]DPDKPortMetric, len(prev.DPDK.Ports))
		for _, port := range prev.DPDK.Ports {
			prevDPDK[port.PortID] = port
		}

		for _, port := range curr.DPDK.Ports {
			old, found := prevDPDK[port.PortID]
			if !found {
				continue
			}

			measured = true
			total += ComputeDelta(old.IPackets, port.IPackets)
		}
	}

	return total, measured
}

func computeIntervalCardDrops(prev, curr *Snapshot) (uint64, bool) {
	var total uint64
	var measured bool

	prevPorts := make(map[string]PortMetrics, len(prev.Ports))
	for _, port := range prev.Ports {
		prevPorts[port.Name] = port
	}

	for _, port := range curr.Ports {
		old, found := prevPorts[port.Name]
		if !found {
			continue
		}

		measured = true
		total += ComputeDelta(old.RXDiscardsPhy, port.RXDiscardsPhy)
		total += ComputeDelta(old.TXDiscardsPhy, port.TXDiscardsPhy)
		total += ComputeDelta(old.RXOutOfBuffer, port.RXOutOfBuffer)
		total += ComputeDelta(old.RXSteerMissedPackets, port.RXSteerMissedPackets)
		total += ComputeDelta(old.TXQueueDrops, port.TXQueueDrops)
	}

	prevChips := make(map[string]ChipMetrics, len(prev.Chips))
	for _, chip := range prev.Chips {
		prevChips[chip.PCISlot] = chip
	}

	for _, chip := range curr.Chips {
		old, found := prevChips[chip.PCISlot]
		if !found {
			continue
		}

		if chip.HasInternalQueueOOB && old.HasInternalQueueOOB {
			measured = true
			total += ComputeDelta(old.DevInternalQueueOOB, chip.DevInternalQueueOOB)
		}

		if chip.HasHairpinOutOfBuf && old.HasHairpinOutOfBuf {
			measured = true
			total += ComputeDelta(old.HairpinOutOfBuffer, chip.HairpinOutOfBuffer)
		}
	}

	if curr.DPDK != nil && prev.DPDK != nil {
		prevDPDK := make(map[int]DPDKPortMetric, len(prev.DPDK.Ports))
		for _, port := range prev.DPDK.Ports {
			prevDPDK[port.PortID] = port
		}

		for _, port := range curr.DPDK.Ports {
			old, found := prevDPDK[port.PortID]
			if !found {
				continue
			}

			measured = true
			total += ComputeDelta(old.IMissed, port.IMissed)
			total += ComputeDelta(old.OErrors, port.OErrors)
		}
	}

	return total, measured
}
