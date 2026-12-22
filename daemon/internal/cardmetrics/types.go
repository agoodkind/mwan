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

// Snapshot captures one point-in-time telemetry sample across all native
// structured-API metric sources on an OVS gateway.
type Snapshot struct {
	CollectedAt    time.Time         `json:"collected_at"`
	Bridge         string            `json:"bridge"`
	IntervalMillis uint32            `json:"interval_millis"`
	SampleSequence uint64            `json:"sample_sequence"`
	Ports          []PortMetrics     `json:"ports,omitempty"`
	Chips          []ChipMetrics     `json:"chips,omitempty"`
	DPDK           *DPDKMetrics      `json:"dpdk,omitempty"`
	OVS            *OVSSwitchMetrics `json:"ovs,omitempty"`
	Conntrack      *ConntrackMetrics `json:"conntrack,omitempty"`
	BGP            *BGPMetrics       `json:"bgp,omitempty"`
	Runtime        *RuntimeMetrics   `json:"runtime,omitempty"`
	Host           *HostMetrics      `json:"host,omitempty"`
	Summary        Summary           `json:"summary"`
	ActiveAlerts   []string          `json:"active_alerts,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
}

// Summary contains scalar rollups mirrored into the YANG card-metrics
// container and the GetCardMetrics gRPC response.
type Summary struct {
	ChipInternalOOBTotal       uint64 `json:"chip_internal_oob_total"`
	ChipInternalOOBPerSec      uint64 `json:"chip_internal_oob_per_sec"`
	HairpinOOBTotal            uint64 `json:"hairpin_oob_total"`
	DPFlowsTotal               uint64 `json:"dp_flows_total"`
	DPFlowsOffloaded           uint64 `json:"dp_flows_offloaded"`
	DPFlowsSoftware            uint64 `json:"dp_flows_software"`
	SWPacketsPerSec            uint64 `json:"sw_packets_per_sec"`
	ChipSharePercent           uint8  `json:"chip_share_percent"`
	StuckDropFlows             uint32 `json:"stuck_drop_flows"`
	ConntrackTotal             uint64 `json:"conntrack_total"`
	ConntrackIPv6Destinations  uint32 `json:"conntrack_ipv6_destinations"`
	LearnedTable6Entries       uint64 `json:"learned_table6_entries"`
	RevFlowTablePerSec         uint64 `json:"rev_flow_table_per_sec"`
	Table0RefreshesPerMin      uint64 `json:"table0_refreshes_per_min"`
	OVSPID                     uint32 `json:"ovs_pid"`
	OVSRestarts                uint64 `json:"ovs_restarts"`
	OVSUptimeSeconds           uint64 `json:"ovs_uptime_seconds"`
	TemperatureMillicelsius    *int32 `json:"temperature_millicelsius,omitempty"`
	IntervalCardDrops          uint64 `json:"interval_card_drops"`
	ConntrackUtilizationPct    uint8  `json:"conntrack_utilization_percent"`
	SoftwareFallbackPercentVal uint8  `json:"software_fallback_percent"`
}

// PortMetrics combines kernel ethtool, OVSDB, and OpenFlow counters for one
// physical, representor, tunnel, or local Sub-Function network interface.
type PortMetrics struct {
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

// OVSSwitchMetrics records structured OVSDB and OpenFlow 1.5 switch state.
type OVSSwitchMetrics struct {
	Bridge               string            `json:"bridge"`
	OtherConfig          map[string]string `json:"other_config,omitempty"`
	Groups               []GroupMetric     `json:"groups,omitempty"`
	Tables               []TableFlowMetric `json:"tables,omitempty"`
	LearnedTable6Entries uint64            `json:"learned_table6_entries"`
	TotalFlowPackets     uint64            `json:"total_flow_packets"`
	TotalFlowBytes       uint64            `json:"total_flow_bytes"`
	CTCleanCPUTicks      uint64            `json:"ct_clean_cpu_ticks"`
	CTCleanCPUPercent    float64           `json:"ct_clean_cpu_percent"`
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
	Total             uint64                `json:"total"`
	IPv4Count         uint64                `json:"ipv4_count"`
	IPv6Count         uint64                `json:"ipv6_count"`
	IPv6Destinations  uint32                `json:"ipv6_destinations"`
	UniqueNATPorts    uint32                `json:"unique_nat_ports"`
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

// HostMetrics records Linux card Arm CPU usage, chip temperature, hugepages,
// and ovs-vswitchd process status.
type HostMetrics struct {
	CPUCores                []CoreCPUMetric `json:"cpu_cores,omitempty"`
	TemperatureMillicelsius *int32          `json:"temperature_millicelsius,omitempty"`
	TemperatureSource       string          `json:"temperature_source,omitempty"`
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

// BuildSummary derives scalar summary counters and per-second rates for curr
// using prev and elapsed when a previous sample is available.
//
// Example:
//
//	Input:  current Snapshot with 520 chip OOB, previous Snapshot with 500, elapsed 2s
//	Output: Summary with ChipInternalOOBTotal 520 and ChipInternalOOBPerSec 10
func BuildSummary(curr, prev *Snapshot, elapsed time.Duration) Summary {
	var out Summary
	if curr == nil {
		return out
	}

	for _, chip := range curr.Chips {
		out.ChipInternalOOBTotal += chip.DevInternalQueueOOB
		out.HairpinOOBTotal += chip.HairpinOutOfBuffer
	}

	if curr.Host != nil {
		out.OVSPID = curr.Host.OVSPID
		out.OVSRestarts = curr.Host.OVSRestarts
		out.OVSUptimeSeconds = curr.Host.OVSUptimeSeconds
		if curr.Host.TemperatureMillicelsius != nil {
			out.TemperatureMillicelsius = new(*curr.Host.TemperatureMillicelsius)
		}
	}

	if curr.OVS != nil {
		out.LearnedTable6Entries = curr.OVS.LearnedTable6Entries
	}

	if curr.Conntrack != nil {
		out.ConntrackTotal = curr.Conntrack.Total
		out.ConntrackIPv6Destinations = curr.Conntrack.IPv6Destinations
		if curr.Conntrack.ConfiguredLimit != nil && *curr.Conntrack.ConfiguredLimit > 0 {
			pct := min(
				(curr.Conntrack.Total*percentScale)/uint64(*curr.Conntrack.ConfiguredLimit),
				percentScale,
			)
			out.ConntrackUtilizationPct = uint8(pct)
		}
	}

	if prev != nil {
		out.IntervalCardDrops = computeIntervalCardDrops(prev, curr)
		if elapsed > 0 {
			seconds := elapsed.Seconds()
			oobDelta := ComputeDelta(prev.Summary.ChipInternalOOBTotal, out.ChipInternalOOBTotal)
			out.ChipInternalOOBPerSec = uint64(float64(oobDelta) / seconds)
			if curr.Runtime != nil && prev.Runtime != nil {
				refDelta := ComputeDelta(
					prev.Runtime.Table0RefreshCount,
					curr.Runtime.Table0RefreshCount,
				)
				out.Table0RefreshesPerMin = uint64(float64(refDelta) * 60.0 / seconds)
			}
		}
	}

	return out
}

func computeIntervalCardDrops(prev, curr *Snapshot) uint64 {
	var total uint64

	prevPorts := make(map[string]PortMetrics, len(prev.Ports))
	for _, port := range prev.Ports {
		prevPorts[port.Name] = port
	}

	for _, port := range curr.Ports {
		old, found := prevPorts[port.Name]
		if !found {
			continue
		}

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

		total += ComputeDelta(old.DevInternalQueueOOB, chip.DevInternalQueueOOB)
		total += ComputeDelta(old.HairpinOutOfBuffer, chip.HairpinOutOfBuffer)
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

			total += ComputeDelta(old.IMissed, port.IMissed)
			total += ComputeDelta(old.OErrors, port.OErrors)
		}
	}

	return total
}
