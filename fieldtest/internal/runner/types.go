// Package runner defines the four-step fieldtest
// execution engine: install network.json, start
// monitoring, send traffic, and report results.
//
// Example:
//
//	Running bf2-clean-restart returns one Result
//	per configured MTU with Pass, Fail, or
//	NotMeasured status.
package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

const (
	maxDSCP       = 63
	dscpShiftBits = 2
	maxVLANID     = 4094
	maxVXLANVNI   = 0x00ffffff
	maxUDPPort    = 65535
	percentScale  = 100
	bytesPerMiB   = 1024 * 1024
)

var (
	errDSCPOutOfRange        = errors.New("DSCP value exceeds 6-bit maximum (63)")
	errVLANParentMissing     = errors.New("VLAN port requires ParentLink")
	errVLANIDInvalid         = errors.New("VLAN port requires VLANID in range 1..4094")
	errVLANAndTunnelConflict = errors.New("port cannot configure both VLANID and Tunnel")
	errTunnelTypeUnsupported = errors.New("tunnel port requires supported Type (vxlan)")
	errTunnelVNIInvalid      = errors.New("tunnel port requires VNI in range 1..16777215")
	errTunnelAddrInvalid     = errors.New(
		"tunnel port requires valid Local and Remote IP addresses",
	)
	errTunnelPortInvalid  = errors.New("tunnel port requires Port in range 1..65535")
	errNeighborIPInvalid  = errors.New("neighbor entry requires valid IP address")
	errNeighborMACInvalid = errors.New("neighbor entry requires valid MAC address")
)

// Status classifies a single fieldtest run
// outcome.
type Status string

const (
	// StatusPass indicates all checks passed with
	// complete measurements.
	StatusPass Status = "pass"
	// StatusFail indicates a measured check failed.
	StatusFail Status = "fail"
	// StatusNotMeasured indicates required data or
	// preconditions were unavailable.
	StatusNotMeasured Status = "not_measured"
)

// Packet describes one UDP packet template or
// expected received header.
type Packet struct {
	Src  netip.AddrPort `json:"src"`
	Dst  netip.AddrPort `json:"dst"`
	TTL  int            `json:"ttl"`
	DSCP uint8          `json:"dscp,omitempty"`
}

// DSCPToTrafficClass converts a 6-bit DSCP code
// point into an IPv4 TOS or IPv6 traffic class
// byte (DSCP << 2).
//
// Callstack: cli > runner > host > [types]
//
// Called by:
//
//	configurePacketConn (internal/host/traffic_linux.go)
//
// What it does:
//  1. Rejects values above 63.
//  2. Shifts dscp left by 2 bits to leave the
//     ECN bits zero.
//
// Example:
//
//	DSCPToTrafficClass(10) returns 40 (0x28).
func DSCPToTrafficClass(dscp uint8) (int, error) {
	if dscp > maxDSCP {
		slog.Error("DSCP value out of range", "dscp", dscp, "err", errDSCPOutOfRange)

		return 0, fmt.Errorf("%w: %d", errDSCPOutOfRange, dscp)
	}

	return int(dscp) << dscpShiftBits, nil
}

// Stream defines one numbered UDP flow sent from
// SendNS and verified in RecvNS.
type Stream struct {
	Name            string `json:"name"`
	SendNS          string `json:"send_ns"`
	RecvNS          string `json:"recv_ns"`
	Packet          Packet `json:"packet"`
	Expected        Packet `json:"expected"`
	RatePPS         int    `json:"rate_pps"`
	ReplyTo         string `json:"reply_to,omitempty"`
	PayloadMTUMinus int    `json:"payload_mtu_minus,omitempty"`
}

// StreamReport records observed packet counts
// and header mismatches for one Stream.
type StreamReport struct {
	Name        string `json:"name"`
	Sent        uint64 `json:"sent"`
	SendErrors  uint64 `json:"send_errors"`
	Received    uint64 `json:"received"`
	Duplicates  uint64 `json:"duplicates"`
	Lost        uint64 `json:"lost"`
	WrongSrc    uint64 `json:"wrong_src"`
	WrongDst    uint64 `json:"wrong_dst"`
	WrongTTL    uint64 `json:"wrong_ttl"`
	PortChanged uint64 `json:"port_changed"`
}

// RouteEvent reports either a watched route
// removal or a route watcher failure.
type RouteEvent struct {
	Removed bool
	Err     error
}

// LinkStats stores kernel interface packet,
// byte, and drop counters at one point in time.
type LinkStats struct {
	TxPackets uint64 `json:"tx_packets"`
	RxPackets uint64 `json:"rx_packets"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxDrops   uint64 `json:"tx_drops"`
	RxDrops   uint64 `json:"rx_drops"`
}

// ThroughputPhase describes one directional
// iperf3 phase inside a multi-phase
// ThroughputSpec. When Spec is non-nil, its
// protocol, endpoints, and link settings
// override the parent ThroughputSpec for that
// phase.
type ThroughputPhase struct {
	Name            string           `json:"name"`
	Bidirectional   bool             `json:"bidirectional"`
	Reverse         bool             `json:"reverse,omitempty"`
	Port            int              `json:"port,omitempty"`
	PayloadBytes    int              `json:"payload_bytes,omitempty"`
	PayloadMTUMinus int              `json:"payload_mtu_minus,omitempty"`
	Spec            *ThroughputSpec  `json:"spec,omitempty"`
	Driver          ThroughputDriver `json:"-"`
}

// ThroughputPhaseReport records the measured
// ThroughputReport for one named phase.
type ThroughputPhaseReport struct {
	Name          string           `json:"name"`
	Bidirectional bool             `json:"bidirectional,omitempty"`
	PayloadBytes  int              `json:"payload_bytes,omitempty"`
	Report        ThroughputReport `json:"report"`
}

// ThroughputSpec configures one iperf3
// throughput measurement across two load-host
// network namespaces.
type ThroughputSpec struct {
	Protocol        string            `json:"protocol"`
	Bidirectional   bool              `json:"bidirectional"`
	Reverse         bool              `json:"reverse,omitempty"`
	ParallelStreams int               `json:"parallel_streams"`
	Duration        time.Duration     `json:"duration"`
	Bitrate         string            `json:"bitrate,omitempty"`
	PayloadBytes    int               `json:"payload_bytes,omitempty"`
	ServerNS        string            `json:"server_ns"`
	ServerBind      string            `json:"server_bind"`
	ClientNS        string            `json:"client_ns"`
	ClientBind      string            `json:"client_bind,omitempty"`
	TargetAddr      string            `json:"target_addr"`
	Port            int               `json:"port"`
	MTUPortStride   int               `json:"mtu_port_stride,omitempty"`
	UploadLink      string            `json:"upload_link"`
	DownloadLink    string            `json:"download_link"`
	Phases          []ThroughputPhase `json:"phases,omitempty"`
}

// ResolveThroughputPort returns the iperf3 TCP or
// UDP port for one phase and MTU pass index.
//
// Callstack: cli > [runner] > host
//
// Called by:
//
//	runThroughputSpec (engine.go)
//
// What it does:
//  1. Uses phase.Port when positive, otherwise
//     falls back to spec.Port.
//  2. Adds mtuIdx multiplied by spec.MTUPortStride
//     when both values are positive so each MTU
//     pass uses distinct ports without TIME_WAIT
//     collisions.
//
// Example:
//
//	A phase port of 5301 with MTUPortStride 10
//	returns 5301 for mtuIdx 0 and 5311 for
//	mtuIdx 1.
func ResolveThroughputPort(
	spec ThroughputSpec,
	phase ThroughputPhase,
	mtuIdx int,
) int {
	basePort := spec.Port
	if phase.Port > 0 {
		basePort = phase.Port
	}

	if spec.MTUPortStride > 0 && mtuIdx > 0 {
		return basePort + (mtuIdx * spec.MTUPortStride)
	}

	return basePort
}

// ResolveThroughputPayloadBytes returns the iperf3
// payload length in bytes for one phase and MTU.
//
// Callstack: cli > [runner] > host
//
// Called by:
//
//	runThroughputPhase (throughput.go)
//
// What it does:
//  1. Uses phase.PayloadBytes when positive.
//  2. Subtracts phase.PayloadMTUMinus from mtu
//     when PayloadMTUMinus is positive and smaller
//     than mtu.
//  3. Falls back to spec.PayloadBytes otherwise.
//
// Example:
//
//	A phase with PayloadMTUMinus 28 returns 1472
//	at MTU 1500 and 1572 at MTU 1600.
func ResolveThroughputPayloadBytes(
	spec ThroughputSpec,
	phase ThroughputPhase,
	mtu int,
) int {
	if phase.PayloadBytes > 0 {
		return phase.PayloadBytes
	}

	if phase.PayloadMTUMinus > 0 && mtu > phase.PayloadMTUMinus {
		return mtu - phase.PayloadMTUMinus
	}

	return spec.PayloadBytes
}

// ICMPv6ErrorSpec configures one ICMPv6 Packet
// Too Big (Type 2) probe carrying a quoted
// IPv6+UDP packet and its expected translated
// outer and inner addresses.
type ICMPv6ErrorSpec struct {
	SendNS             string        `json:"send_ns"`
	RecvNS             string        `json:"recv_ns"`
	SrcIP              netip.Addr    `json:"src_ip"`
	DstIP              netip.Addr    `json:"dst_ip"`
	ExpectedSrcIP      netip.Addr    `json:"expected_src_ip"`
	ExpectedDstIP      netip.Addr    `json:"expected_dst_ip"`
	InnerSrcIP         netip.Addr    `json:"inner_src_ip"`
	InnerDstIP         netip.Addr    `json:"inner_dst_ip"`
	ExpectedInnerSrcIP netip.Addr    `json:"expected_inner_src_ip"`
	ExpectedInnerDstIP netip.Addr    `json:"expected_inner_dst_ip"`
	InnerSrcPort       uint16        `json:"inner_src_port"`
	InnerDstPort       uint16        `json:"inner_dst_port"`
	ReportedMTU        uint32        `json:"reported_mtu"`
	Timeout            time.Duration `json:"timeout"`
}

// FragmentedUDPSpec configures one fragmented
// UDP probe that clears DF so Linux fragments
// each datagram and verifies reassembly in
// RecvNS.
type FragmentedUDPSpec struct {
	SendNS       string         `json:"send_ns"`
	RecvNS       string         `json:"recv_ns"`
	Src          netip.AddrPort `json:"src"`
	Dst          netip.AddrPort `json:"dst"`
	ExpectedSrc  netip.AddrPort `json:"expected_src"`
	ExpectedDst  netip.AddrPort `json:"expected_dst"`
	PayloadBytes int            `json:"payload_bytes"`
	Count        int            `json:"count"`
	Timeout      time.Duration  `json:"timeout"`
}

// DHCPv4ServerSpec configures one minimal
// RFC 2131 DHCPv4 server running inside a
// load-host network namespace.
type DHCPv4ServerSpec struct {
	Namespace     string
	Link          string
	ServerIP      netip.Addr
	ClientIP      netip.Addr
	PrefixLen     int
	RouterIP      netip.Addr
	LeaseDuration time.Duration
	InitialDelay  time.Duration
}

// DHCPv6ServerSpec configures one minimal
// RFC 8415 DHCPv6-PD server running inside a
// load-host network namespace.
type DHCPv6ServerSpec struct {
	Namespace         string
	Link              string
	ServerDUID        []byte
	DelegatedPrefix   netip.Prefix
	T1                time.Duration
	T2                time.Duration
	PreferredLifetime time.Duration
	ValidLifetime     time.Duration
}

// MultiTupleUDPSpec configures a multi-flow UDP
// burst sent from SendNS across FlowCount
// distinct source ports starting at BaseSrcPort.
type MultiTupleUDPSpec struct {
	SendNS      string
	SrcIP       netip.Addr
	Dst         netip.AddrPort
	BaseSrcPort uint16
	FlowCount   int
	Repeat      int
	Interval    time.Duration
}

// UDPEchoBurstSpec configures an uncapped two-way
// UDP echo burst from SendNS to Dst in RecvNS for
// Duration using Concurrency workers cycling
// through source ports BaseSrcPort..MaxSrcPort.
type UDPEchoBurstSpec struct {
	SendNS       string
	RecvNS       string
	ExtraRecvNS  []string
	SrcIP        netip.Addr
	Dst          netip.AddrPort
	ListenAddr   netip.AddrPort
	BaseSrcPort  uint16
	MaxSrcPort   uint16
	Duration     time.Duration
	Concurrency  int
	ReplyTimeout time.Duration
}

// UDPEchoBurstReport records exchange counts,
// timeouts, and reply rate for RunUDPEchoBurst.
type UDPEchoBurstReport struct {
	Attempted     uint64  `json:"attempted"`
	Replied       uint64  `json:"replied"`
	TimedOut      uint64  `json:"timed_out"`
	RepliesPerSec float64 `json:"replies_per_sec"`
}

// WeightedLBTarget identifies one ISP namespace
// and the expected post-NAT source IP for flows
// hashed onto that ISP.
type WeightedLBTarget struct {
	Namespace     string
	ExpectedSrcIP netip.Addr
}

// WeightedLBSpec configures a multi-flow UDP
// load-balancing check sent from SendNS across
// FlowCount distinct 5-tuples and received across
// Targets.
type WeightedLBSpec struct {
	SendNS         string
	SrcIP          netip.Addr
	DstIP          netip.Addr
	BaseSrcPort    uint16
	BaseDstPort    uint16
	FlowCount      int
	PacketsPerFlow int
	RatePPSPerFlow int
	PayloadBytes   int
	SendTTL        int
	ExpectedTTL    int
	SendReply      bool
	Targets        []WeightedLBTarget
}

// WeightedLBTargetReport records observed flow
// and packet counts for one WeightedLBTarget.
type WeightedLBTargetReport struct {
	Namespace string `json:"namespace"`
	Flows     int    `json:"flows"`
	Packets   uint64 `json:"packets"`
	WrongSrc  uint64 `json:"wrong_src"`
	WrongDst  uint64 `json:"wrong_dst"`
	WrongTTL  uint64 `json:"wrong_ttl"`
}

// WeightedLBReport records aggregate delivery
// and per-target distribution for RunWeightedLB.
type WeightedLBReport struct {
	TotalSent       uint64                   `json:"total_sent"`
	SendErrors      uint64                   `json:"send_errors"`
	TotalReceived   uint64                   `json:"total_received"`
	Lost            uint64                   `json:"lost"`
	RepliesReceived uint64                   `json:"replies_received"`
	WrongSrc        uint64                   `json:"wrong_src"`
	WrongDst        uint64                   `json:"wrong_dst"`
	WrongTTL        uint64                   `json:"wrong_ttl"`
	Targets         []WeightedLBTargetReport `json:"targets"`
}

// TCPChurnSpec configures a high-rate short-lived
// TCP connection churn run from SendNS to Dst in
// RecvNS, recording each connection's observed
// peer (srcIP, srcPort) on the receiver side.
type TCPChurnSpec struct {
	SendNS        string
	RecvNS        string
	SrcIP         netip.Addr
	Dst           netip.AddrPort
	ExpectedSrcIP netip.Addr
	Connections   int
	Concurrency   int
	DialTimeout   time.Duration
	PayloadBytes  int
}

// TCPChurnReport records connection completion,
// NAT source-IP verification, and concurrent
// (srcIP, srcPort) collision counts for
// RunTCPChurn.
type TCPChurnReport struct {
	Attempted            int `json:"attempted"`
	Succeeded            int `json:"succeeded"`
	Failed               int `json:"failed"`
	ObservedPeers        int `json:"observed_peers"`
	UniqueNATPorts       int `json:"unique_nat_ports"`
	WrongSrcIP           int `json:"wrong_src_ip"`
	PrivateSrcIPLeaks    int `json:"private_src_ip_leaks"`
	ConcurrentCollisions int `json:"concurrent_collisions"`
	MaxConcurrentActive  int `json:"max_concurrent_active"`
}

// ColdTCPTarget identifies one ISP namespace and
// the expected translated source IP for cold TCP
// sessions hashed onto that ISP.
type ColdTCPTarget struct {
	Namespace     string
	ExpectedSrcIP netip.Addr
}

// ColdTCPSpec configures a multi-ISP cold TCP
// session batch from SendNS to Dst across
// Targets, verifying full TCP handshake, payload
// echo, and clean close without split-ISP resets.
type ColdTCPSpec struct {
	SendNS       string
	SrcIP        netip.Addr
	Dst          netip.AddrPort
	ListenAddr   netip.AddrPort
	BaseSrcPort  uint16
	Sessions     int
	Concurrency  int
	DialTimeout  time.Duration
	PayloadBytes int
	Targets      []ColdTCPTarget
}

// ColdTCPTargetReport records observed sessions
// and source-IP checks for one ColdTCPTarget.
type ColdTCPTargetReport struct {
	Namespace  string `json:"namespace"`
	Accepted   int    `json:"accepted"`
	Completed  int    `json:"completed"`
	WrongSrcIP int    `json:"wrong_src_ip"`
}

// ColdTCPReport records connection completion,
// TCP reset counts, and per-ISP distribution for
// RunColdTCP.
type ColdTCPReport struct {
	Attempted   int                   `json:"attempted"`
	Succeeded   int                   `json:"succeeded"`
	Failed      int                   `json:"failed"`
	ResetErrors int                   `json:"reset_errors"`
	WrongSrcIP  int                   `json:"wrong_src_ip"`
	Targets     []ColdTCPTargetReport `json:"targets"`
}

// ThroughputReport records measured Mbps, packet
// rates, and loss or retransmit counts from one
// iperf3 run.
type ThroughputReport struct {
	Protocol          string                  `json:"protocol"`
	DurationSeconds   float64                 `json:"duration_seconds"`
	UploadMbps        float64                 `json:"upload_mbps"`
	DownloadMbps      float64                 `json:"download_mbps"`
	TotalMbps         float64                 `json:"total_mbps"`
	UploadPPS         float64                 `json:"upload_pps"`
	DownloadPPS       float64                 `json:"download_pps"`
	TotalPPS          float64                 `json:"total_pps"`
	UploadRetransmits uint64                  `json:"upload_retransmits,omitempty"`
	UDPLostPackets    uint64                  `json:"udp_lost_packets,omitempty"`
	UDPPackets        uint64                  `json:"udp_packets,omitempty"`
	Phases            []ThroughputPhaseReport `json:"phases,omitempty"`
}

// LinkDelta records packet counter changes on
// one load-host interface during a test run.
type LinkDelta struct {
	Namespace string    `json:"namespace"`
	Link      string    `json:"link"`
	Delta     LinkStats `json:"delta"`
}

// HostResourceSnapshot captures raw load-host CPU
// jiffies and RAM usage at one point in time.
type HostResourceSnapshot struct {
	TotalTicks    uint64
	IdleTicks     uint64
	MemTotalBytes uint64
	MemUsedBytes  uint64
}

// HostResourceReport records load-host CPU busy
// percentage and RAM usage for one MTU run.
type HostResourceReport struct {
	CPUPercent  float64 `json:"cpu_percent"`
	MemUsedMiB  uint64  `json:"mem_used_mib"`
	MemTotalMiB uint64  `json:"mem_total_mib"`
}

// CoreCPU records one BlueField Arm core's busy
// percentage.
type CoreCPU struct {
	Core        string  `json:"core"`
	BusyPercent float64 `json:"busy_percent"`
}

// PMDThreadReport records one OVS-DOCA/DPDK PMD
// thread's packet count and processing vs
// busy-loop percentage.
type PMDThreadReport struct {
	CoreID            int     `json:"core_id"`
	PacketsReceived   uint64  `json:"packets_received"`
	ProcessingPercent float64 `json:"processing_percent"`
	BusyLoopPercent   float64 `json:"busy_loop_percent"`
}

// CardResourceReport records BlueField-2 card
// Arm CPU, PMD work vs busy-loop breakdown,
// memory, hugepages, temperature, and OVS
// process status decoded from GetCardMetrics.
type CardResourceReport struct {
	CPUAveragePercent       float64           `json:"cpu_average_percent"`
	CPUMaxCorePercent       float64           `json:"cpu_max_core_percent"`
	CPUCores                []CoreCPU         `json:"cpu_cores,omitempty"`
	RealWorkCPUPercent      float64           `json:"real_work_cpu_percent"`
	BusyLoopCPUPercent      float64           `json:"busy_loop_cpu_percent"`
	NonPMDCPUAveragePercent float64           `json:"non_pmd_cpu_avg_percent"`
	PMDProcessingPercent    float64           `json:"pmd_processing_percent"`
	PMDBusyLoopPercent      float64           `json:"pmd_busy_loop_percent"`
	PMDCoreCount            int               `json:"pmd_core_count,omitempty"`
	PMDThreads              []PMDThreadReport `json:"pmd_threads,omitempty"`
	CTCleanCPUPercent       float64           `json:"ct_clean_cpu_percent"`
	TemperatureCelsius      float64           `json:"temperature_celsius"`
	TemperatureMeasured     bool              `json:"temperature_measured"`
	MemUsedMiB              uint64            `json:"mem_used_mib"`
	MemTotalMiB             uint64            `json:"mem_total_mib"`
	HugePagesUsed           uint64            `json:"hugepages_used"`
	HugePagesTotal          uint64            `json:"hugepages_total"`
	HugePageSizeKiB         uint64            `json:"hugepage_size_kib"`
	OVSRestarts             uint64            `json:"ovs_restarts"`
	OVSUptimeSeconds        uint64            `json:"ovs_uptime_seconds"`
}

// ComputeHostResourceReport calculates delta CPU
// busy percentage and post-run RAM MiB from two
// HostResourceSnapshot readings.
//
// Callstack: cli > [runner] > report
//
// Called by:
//
//	runSingleMTU (engine.go)
//
// What it does:
//  1. Computes busy percentage from total and
//     idle jiffies deltas when total ticks
//     advanced.
//  2. Converts post-run memory bytes into MiB.
//
// Example:
//
//	Total delta 200 and idle delta 50 yields
//	CPUPercent 75.0.
func ComputeHostResourceReport(
	before HostResourceSnapshot,
	after HostResourceSnapshot,
) HostResourceReport {
	var cpuPercent float64
	totalDelta := subU64(after.TotalTicks, before.TotalTicks)
	if totalDelta > 0 {
		idleDelta := min(subU64(after.IdleTicks, before.IdleTicks), totalDelta)
		busyDelta := totalDelta - idleDelta
		cpuPercent = (float64(busyDelta) * float64(percentScale)) / float64(totalDelta)
	}

	return HostResourceReport{
		CPUPercent:  cpuPercent,
		MemUsedMiB:  after.MemUsedBytes / bytesPerMiB,
		MemTotalMiB: after.MemTotalBytes / bytesPerMiB,
	}
}

// CardMetricsSample records one GetCardMetrics
// sample with explicit measurement presence
// flags decoded from snapshot_json.
type CardMetricsSample struct {
	SampleSequence           uint64              `json:"sample_sequence"`
	ChipSharePercent         uint32              `json:"chip_share_percent"`
	ChipShareMeasured        bool                `json:"chip_share_measured"`
	DPFlowsTotal             uint64              `json:"dp_flows_total"`
	DPFlowsOffloaded         uint64              `json:"dp_flows_offloaded"`
	DPFlowsOffloadedMeasured bool                `json:"dp_flows_offloaded_measured"`
	DPFlowsSoftware          uint64              `json:"dp_flows_software"`
	OffloadedPackets         uint64              `json:"offloaded_packets"`
	SoftwarePackets          uint64              `json:"software_packets"`
	SoftwareFallbackPercent  uint32              `json:"software_fallback_percent"`
	SoftwareFallbackMeasured bool                `json:"software_fallback_measured"`
	SWPacketsPerSec          uint64              `json:"sw_packets_per_sec"`
	StuckDropFlows           uint32              `json:"stuck_drop_flows"`
	StuckDropFlowsMeasured   bool                `json:"stuck_drop_flows_measured"`
	ChipInternalOOBTotal     uint64              `json:"chip_internal_oob_total"`
	HairpinOOBTotal          uint64              `json:"hairpin_oob_total"`
	IntervalCardDrops        uint64              `json:"interval_card_drops"`
	Table0RefreshCount       uint64              `json:"table0_refresh_count,omitempty"`
	Table0RefreshMeasured    bool                `json:"table0_refresh_measured,omitempty"`
	ActiveAlerts             []string            `json:"active_alerts,omitempty"`
	CardResources            *CardResourceReport `json:"card_resources,omitempty"`
}

// OffloadCheck defines hardware-offload pass
// criteria evaluated against the post-traffic
// CardMetricsSample.
type OffloadCheck struct {
	RequireOffloadedFlows   bool
	MinChipSharePercent     uint32
	MaxStuckDropFlows       uint32
	AllowAlerts             []string
	RequireAlerts           []string
	MinTable0RefreshDelta   uint64
	MaxTable0RefreshDelta   *uint64
	MaxChipInternalOOBDelta *uint64
	MaxHairpinOOBDelta      *uint64
}

// CardMetricsReport pairs pre-traffic and
// post-traffic card metrics samples with
// computed OOB and packet deltas and the offload
// verdict.
type CardMetricsReport struct {
	Before                  CardMetricsSample `json:"before"`
	After                   CardMetricsSample `json:"after"`
	DeltaChipInternalOOB    uint64            `json:"delta_chip_internal_oob"`
	DeltaHairpinOOB         uint64            `json:"delta_hairpin_oob"`
	OffloadedPacketsDelta   uint64            `json:"offloaded_packets_delta"`
	SoftwarePacketsDelta    uint64            `json:"software_packets_delta"`
	OffloadedPacketsPercent float64           `json:"offloaded_packets_percent"`
	SoftwarePacketsPercent  float64           `json:"software_packets_percent"`
	Table0RefreshDelta      uint64            `json:"table0_refresh_delta,omitempty"`
	OffloadVerified         bool              `json:"offload_verified"`
	FailureReason           string            `json:"failure_reason,omitempty"`
}

// BGPPeerStatus records one GoBGP peer session
// state reported by mwan-daemon.
type BGPPeerStatus struct {
	Address      string `json:"address"`
	AFI          string `json:"afi"`
	SessionState string `json:"session_state"`
	Established  bool   `json:"established"`
}

// BGPStatus records daemon-wide BGP announcement
// and peer establishment state reported by
// mwan-daemon.
type BGPStatus struct {
	Announcing     bool            `json:"announcing"`
	AllEstablished bool            `json:"all_established"`
	Peers          []BGPPeerStatus `json:"peers,omitempty"`
}

// ProviderStatus records one WAN provider's
// health and eligibility state reported by
// mwan-daemon GetStatus.
type ProviderStatus struct {
	Name          string `json:"name"`
	InterfaceName string `json:"interface_name"`
	LinkUp        bool   `json:"link_up"`
	IPv4Healthy   bool   `json:"ipv4_healthy"`
	IPv6Healthy   bool   `json:"ipv6_healthy"`
	IPv4Eligible  bool   `json:"ipv4_eligible"`
	IPv6Eligible  bool   `json:"ipv6_eligible"`
}

// CardMetricsTimelinePoint records one periodic
// 5-second BlueField-2 card metrics interval
// captured while traffic runs.
type CardMetricsTimelinePoint struct {
	ElapsedSeconds   float64 `json:"elapsed_s"`
	ChipSharePct     uint32  `json:"chip_share_pct"`
	HWPPS            uint64  `json:"hw_pps"`
	SWPPS            uint64  `json:"sw_pps"`
	PMDProcessingPct float64 `json:"pmd_processing_pct"`
	NonPMDCPUAvgPct  float64 `json:"non_pmd_cpu_avg_pct"`
	RealWorkCPUPct   float64 `json:"real_work_cpu_pct"`
	MemoryUsedPct    float64 `json:"memory_used_pct"`
}

// Result is the structured outcome of running
// one Test at one MTU.
type Result struct {
	TestID              string                     `json:"test_id"`
	MTU                 int                        `json:"mtu"`
	Status              Status                     `json:"status"`
	Reason              string                     `json:"reason,omitempty"`
	Streams             []StreamReport             `json:"streams,omitempty"`
	RouteRemoved        bool                       `json:"route_removed"`
	RouteRemovedAfter   time.Duration              `json:"route_removed_after,omitempty"`
	MetricsSamples      uint64                     `json:"metrics_samples"`
	HostCounters        []LinkDelta                `json:"host_counters,omitempty"`
	CardMetrics         *CardMetricsReport         `json:"card_metrics,omitempty"`
	CardMetricsTimeline []CardMetricsTimelinePoint `json:"card_metrics_timeline,omitempty"`
	Throughput          *ThroughputReport          `json:"throughput,omitempty"`
	HostResources       *HostResourceReport        `json:"host_resources,omitempty"`
	CardResources       *CardResourceReport        `json:"card_resources,omitempty"`
}

// HostRoute is one static route on the load host.
type HostRoute struct {
	Dst netip.Prefix
	Via netip.Addr
}

// HostNeighbor is one static ARP or NDP neighbor
// entry on the load host.
type HostNeighbor struct {
	IP  netip.Addr
	MAC string
}

// HostTunnel declares one virtual tunnel
// interface (such as VXLAN) created inside a
// HostPort namespace on the load host.
type HostTunnel struct {
	Type   string
	VNI    uint32
	Local  netip.Addr
	Remote netip.Addr
	Port   int
}

// HostPort declares one test port on the load
// host. For physical ports, SetupNetwork creates
// Namespace and moves Link into it. When VLANID
// and ParentLink are set, SetupNetwork creates an
// 802.1Q VLAN subinterface named Link on
// ParentLink inside Namespace. When Tunnel is
// set, SetupNetwork creates the tunnel interface
// inside Namespace. An empty MAC keeps the
// existing hardware address.
type HostPort struct {
	Namespace     string
	Link          string
	ParentLink    string
	VLANID        uint16
	Tunnel        *HostTunnel
	MAC           string
	Addrs         []netip.Prefix
	LoopbackAddrs []netip.Prefix
	Routes        []HostRoute
	Neighbors     []HostNeighbor
}

// ValidateHostPort checks that physical, VLAN,
// tunnel, and neighbor HostPort fields are
// consistent.
//
// Callstack: cli > runner > host > [types]
//
// Called by:
//
//	SetupNetwork (internal/host/setup_linux.go)
//
// What it does:
//  1. Accepts physical ports with ParentLink,
//     VLANID, and Tunnel unset.
//  2. Requires both ParentLink and a 1..4094
//     VLANID when either VLAN field is set
//     without Tunnel.
//  3. Rejects ports that set both VLANID and
//     Tunnel, and validates VXLAN tunnel fields.
//  4. Requires a valid IP address and MAC address
//     for every configured static neighbor entry.
//
// Example:
//
//	HostPort{Link: "nic0.100", ParentLink: "nic0",
//	VLANID: 100} passes validation.
func ValidateHostPort(port HostPort) error {
	if port.VLANID != 0 && port.Tunnel != nil {
		slog.Error(
			"port configures both VLANID and Tunnel",
			"link",
			port.Link,
			"err",
			errVLANAndTunnelConflict,
		)

		return fmt.Errorf("%w on %s", errVLANAndTunnelConflict, port.Link)
	}

	if port.Tunnel != nil {
		if err := validateHostTunnel(port.Link, port.Tunnel); err != nil {
			return err
		}
	} else if port.VLANID != 0 || port.ParentLink != "" {
		if port.ParentLink == "" {
			slog.Error(
				"VLAN port missing parent link",
				"link",
				port.Link,
				"err",
				errVLANParentMissing,
			)

			return fmt.Errorf("%w on %s", errVLANParentMissing, port.Link)
		}

		if port.VLANID == 0 || port.VLANID > maxVLANID {
			slog.Error(
				"VLAN port has invalid VLAN ID",
				"link",
				port.Link,
				"vlan",
				port.VLANID,
				"err",
				errVLANIDInvalid,
			)

			return fmt.Errorf("%w on %s: %d", errVLANIDInvalid, port.Link, port.VLANID)
		}
	}

	for _, neighbor := range port.Neighbors {
		if !neighbor.IP.IsValid() {
			slog.Error("neighbor IP invalid", "link", port.Link, "err", errNeighborIPInvalid)

			return fmt.Errorf("%w on %s", errNeighborIPInvalid, port.Link)
		}

		if _, err := net.ParseMAC(neighbor.MAC); err != nil {
			slog.Error(
				"neighbor MAC invalid",
				"link",
				port.Link,
				"ip",
				neighbor.IP,
				"mac",
				neighbor.MAC,
				"err",
				err,
			)

			return fmt.Errorf("%w on %s: %w", errNeighborMACInvalid, port.Link, err)
		}
	}

	return nil
}

func validateHostTunnel(link string, tunnel *HostTunnel) error {
	if tunnel.Type != "vxlan" {
		slog.Error(
			"tunnel port has unsupported type",
			"link",
			link,
			"type",
			tunnel.Type,
			"err",
			errTunnelTypeUnsupported,
		)

		return fmt.Errorf("%w on %s: %q", errTunnelTypeUnsupported, link, tunnel.Type)
	}

	if tunnel.VNI == 0 || tunnel.VNI > maxVXLANVNI {
		slog.Error(
			"tunnel port has invalid VNI",
			"link",
			link,
			"vni",
			tunnel.VNI,
			"err",
			errTunnelVNIInvalid,
		)

		return fmt.Errorf("%w on %s: %d", errTunnelVNIInvalid, link, tunnel.VNI)
	}

	if !tunnel.Local.IsValid() || !tunnel.Remote.IsValid() {
		slog.Error(
			"tunnel port has invalid endpoint IP",
			"link",
			link,
			"local",
			tunnel.Local,
			"remote",
			tunnel.Remote,
			"err",
			errTunnelAddrInvalid,
		)

		return fmt.Errorf("%w on %s", errTunnelAddrInvalid, link)
	}

	if tunnel.Port <= 0 || tunnel.Port > maxUDPPort {
		slog.Error(
			"tunnel port has invalid UDP port",
			"link",
			link,
			"port",
			tunnel.Port,
			"err",
			errTunnelPortInvalid,
		)

		return fmt.Errorf("%w on %s: %d", errTunnelPortInvalid, link, tunnel.Port)
	}

	return nil
}

// GatewayConfig stores the network.json and
// config.toml bytes that a test installs on the
// gateway.
type GatewayConfig struct {
	NetworkJSON []byte
	ConfigTOML  []byte
}

// Undo reverses one setup step. A setup step can
// return an Undo alongside an error, and the
// caller runs that Undo in both cases.
type Undo func(ctx context.Context) error

// RunOptions configures one invocation of Run.
type RunOptions struct {
	GatewayHost string
	MTUOverride int
	Settle      time.Duration
}

// HostNetwork abstracts load-host network setup,
// routing, and link inspection operations.
type HostNetwork interface {
	VerifyMgmtRoute(target string, forbiddenLinks []string) error
	SetupNetwork(ctx context.Context, ports []HostPort) (Undo, error)
	WaitRoute(ctx context.Context, nsName string, prefix netip.Prefix) error
	LinkSpeedMbps(nsName string, linkName string) (uint32, error)
	SetMTU(nsName string, linkName string, mtu int) (int, error)
	SetLinkMAC(ctx context.Context, nsName string, linkName string, mac string) error
	SetLoopbackAddr(ctx context.Context, nsName string, addr netip.Prefix, present bool) error
	LinkCounters(nsName string, linkName string) (LinkStats, error)
	WatchRoute(
		ctx context.Context,
		nsName string,
		prefix netip.Prefix,
	) (<-chan RouteEvent, error)
}

// HostBIRD abstracts starting and live-reloading
// the load-host BIRD routing daemon.
type HostBIRD interface {
	StartBIRD(ctx context.Context, nsName string, config []byte) (Undo, error)
	ReconfigureBIRD(ctx context.Context, nsName string, config []byte) error
}

// HostDHCP abstracts the load-host DHCPv4 and
// DHCPv6-PD responder lifecycles and runtime
// controls.
type HostDHCP interface {
	StartDHCPv4Server(ctx context.Context, spec DHCPv4ServerSpec) (Undo, error)
	SetDHCPv4Delay(delay time.Duration)
	SetDHCPv4ClientIP(ip netip.Addr)
	WaitDHCPv4ClientIP(ctx context.Context, ip netip.Addr) error
	WaitDHCPv4Renewal(ctx context.Context, ip netip.Addr) error
	StartDHCPv6Server(ctx context.Context, spec DHCPv6ServerSpec) (Undo, error)
	SetDHCPv6Prefix(prefix netip.Prefix)
	WaitDHCPv6Prefix(ctx context.Context, prefix netip.Prefix) error
}

// HostTraffic abstracts load-host traffic
// generation and resource sampling operations.
type HostTraffic interface {
	ResourceSnapshot() (HostResourceSnapshot, error)
	RunStreams(
		ctx context.Context,
		streams []Stream,
		mtu int,
		ready chan<- struct{},
		stop <-chan struct{},
	) ([]StreamReport, error)
	RunThroughput(
		ctx context.Context,
		spec ThroughputSpec,
		mtu int,
	) (ThroughputReport, error)
	SendAndVerifyICMPv6Error(ctx context.Context, spec ICMPv6ErrorSpec) error
	SendICMPv6ErrorFlood(
		ctx context.Context,
		spec ICMPv6ErrorSpec,
		pps int,
		duration time.Duration,
	) error
	SendAndVerifyFragmentedUDP(ctx context.Context, spec FragmentedUDPSpec) error
	SendMultiTupleUDP(ctx context.Context, spec MultiTupleUDPSpec) error
	RunUDPEchoBurst(ctx context.Context, spec UDPEchoBurstSpec) (UDPEchoBurstReport, error)
	RunWeightedLB(ctx context.Context, spec WeightedLBSpec) (WeightedLBReport, error)
	RunTCPChurn(ctx context.Context, spec TCPChurnSpec) (TCPChurnReport, error)
}

// HostColdTCP abstracts multi-ISP cold TCP
// session execution on the load host.
type HostColdTCP interface {
	RunColdTCP(ctx context.Context, spec ColdTCPSpec) (ColdTCPReport, error)
}

// ActiveTCPSpec configures a pool of long-lived
// TCP echo connections kept open across a
// gateway transition such as DHCP lease rotation
// or ISP failover and failback.
type ActiveTCPSpec struct {
	SendNS      string
	RecvNS      string
	SrcIP       netip.Addr
	Dst         netip.AddrPort
	ListenAddr  netip.AddrPort
	BaseSrcPort uint16
	Connections int
	DialTimeout time.Duration
	IOTimeout   time.Duration
}

// ActiveTCPReport records one echo probe pass
// across every open connection in an
// ActiveTCPPool.
type ActiveTCPReport struct {
	Total          int
	Succeeded      int
	Failed         int
	ObservedSrcIPs []netip.Addr
}

// ActiveTCPHandle manages long-lived TCP echo
// connections opened by HostActiveTCP.
type ActiveTCPHandle struct {
	ProbeEcho func(ctx context.Context) (ActiveTCPReport, error)
	Close     func() error
}

// HostActiveTCP abstracts opening long-lived TCP
// echo connections that stay open across a
// gateway transition.
type HostActiveTCP interface {
	OpenActiveTCP(ctx context.Context, spec ActiveTCPSpec) (*ActiveTCPHandle, error)
}

// Host abstracts Linux load-host operations so
// the engine stays testable without root.
type Host interface {
	HostNetwork
	HostBIRD
	HostTraffic
	HostColdTCP
	HostActiveTCP
	HostDHCP
}

// PortPhyCounters stores physical-wire packet
// counters read from ethtool -S on one gateway
// network port.
type PortPhyCounters struct {
	RxPacketsPhy uint64 `json:"rx_packets_phy"`
	TxPacketsPhy uint64 `json:"tx_packets_phy"`
}

// GatewayInspect abstracts read-only gateway
// state, status, metrics, and flow queries.
type GatewayInspect interface {
	LoadedNetworkHash(ctx context.Context) (string, error)
	CardMetrics(ctx context.Context) (CardMetricsSample, error)
	BGPStatus(ctx context.Context) (BGPStatus, error)
	ProviderStatuses(ctx context.Context) ([]ProviderStatus, error)
	DumpFlows(ctx context.Context, bridge string) (string, error)
	DumpGroups(ctx context.Context, bridge string) (string, error)
	DumpConntrack(ctx context.Context) (string, error)
	PortPhyCounters(ctx context.Context, ports []string) (map[string]PortPhyCounters, error)
}

// GatewaySystem abstracts gateway binary upgrade,
// card reboot, systemd boot-diagnostic, and OVS
// PMD tuning SSH operations.
type GatewaySystem interface {
	GatewayOVSTuning
	CheckNetwork(ctx context.Context, networkJSON []byte) (string, error)
	ReloadDaemon(ctx context.Context, config *GatewayConfig) error
	SwapDaemonBinary(ctx context.Context) error
	RollbackDaemonBinary(ctx context.Context) error
	CleanupDaemonBinary(ctx context.Context) error
	RebootCard(ctx context.Context) error
	BootID(ctx context.Context) (string, error)
	CheckSystemdOrderingCycles(ctx context.Context) error
}

// GatewayOVSTuning abstracts Open vSwitch
// other_config reads and Poll Mode Driver (PMD)
// core-mask and RX-queue tuning over SSH.
type GatewayOVSTuning interface {
	GetOVSOtherConfig(ctx context.Context, key string) (string, error)
	GetOVSInterfaceOption(ctx context.Context, iface, key string) (string, error)
	SetOVSOtherConfig(ctx context.Context, key, value string) error
	SetPMDCores(ctx context.Context, mask string, rxq int) error
	RestoreOVSGroups(ctx context.Context, bridge string, groupLines []string) error
	RestoreOVSFlows(ctx context.Context, bridge string, flowLines []string) error
	ReadOVSLogTail(ctx context.Context, lines int) (string, error)
	FlushDatapathFlows(ctx context.Context) error
	DumpDatapathFlows(ctx context.Context) (string, error)
	SetOVSPortState(ctx context.Context, bridge string, port string, linkUp bool) error
}

// Gateway abstracts gateway gRPC and SSH
// operations for a fieldtest run.
type Gateway interface {
	GatewayInspect
	GatewaySystem
	InstallConfig(ctx context.Context, config GatewayConfig) (Undo, error)
	WaitHealthy(ctx context.Context) error
	RestartDaemon(ctx context.Context) error
	StopDaemon(ctx context.Context) error
	KillDaemon(ctx context.Context) error
	FreezeDaemon(ctx context.Context) error
	ThawDaemon(ctx context.Context) error
	RestartOVS(ctx context.Context) error
}

// Test declares one self-contained gateway
// fieldtest scenario.
type Test struct {
	ID                       string
	Summary                  string
	SkipGateway              bool
	Gateway                  GatewayConfig
	Ports                    []HostPort
	BIRDConfig               []byte
	DHCPv4Server             *DHCPv4ServerSpec
	DHCPv6Server             *DHCPv6ServerSpec
	RequiredRoutes           []netip.Prefix
	WatchNS                  string
	WatchedRoute             netip.Prefix
	ExpectRouteRemovalWithin time.Duration
	MTUs                     []int
	Streams                  []Stream
	Throughput               *ThroughputSpec
	Offload                  *OffloadCheck
	Action                   func(ctx context.Context, host Host, gw Gateway) error
	ActionBeforeTraffic      bool
	ActionCleanup            func(ctx context.Context, host Host, gw Gateway) error
	WatchAfterAction         bool
	prepareMTU               func(context.Context, Gateway, GatewayConfig, int) error
}

// WithMTUSetup returns a copy of the test with
// gateway setup for each requested MTU.
//
// Callstack: scenario > [WithMTUSetup] > Run
//
// Called by:
//
//	IPv6CTCeiling (tracked_destinations.go)
//
// What it does:
//
//	Run completes setup before it samples counters
//	and checks the required routes. A setup error
//	prevents measurement for that MTU.
//
// Example:
//
//	Changing both card ports to MTU 1500 can
//	interrupt the default route. Run waits for
//	the route before it starts watching for loss.
func (test Test) WithMTUSetup(
	setup func(context.Context, Gateway, GatewayConfig, int) error,
) Test {
	test.prepareMTU = setup

	return test
}

// Pass builds a passing Result when evidence is
// present, or NotMeasured if streams is empty.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	Evaluate (engine.go)
//
// What it does:
//  1. Rejects empty stream evidence as
//     StatusNotMeasured.
//  2. Returns a StatusPass Result otherwise.
//
// Example:
//
//	Passing four StreamReport entries yields a
//	Result with status "pass".
func Pass(
	testID string,
	mtu int,
	streams []StreamReport,
	metricsSamples uint64,
	counters []LinkDelta,
) Result {
	if len(streams) == 0 {
		return NotMeasured(testID, mtu, "no stream measurements recorded")
	}

	return Result{
		TestID:              testID,
		MTU:                 mtu,
		Status:              StatusPass,
		Reason:              "",
		Streams:             streams,
		RouteRemoved:        false,
		RouteRemovedAfter:   0,
		MetricsSamples:      metricsSamples,
		HostCounters:        counters,
		CardMetrics:         nil,
		CardMetricsTimeline: nil,
		Throughput:          nil,
		HostResources:       nil,
		CardResources:       nil,
	}
}

// Fail builds a failing Result when measured
// evidence shows a failure.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	Evaluate (engine.go)
//
// What it does:
//  1. Rejects empty reason as StatusNotMeasured.
//  2. Returns a StatusFail Result with evidence.
//
// Example:
//
//	Five lost packets produce status "fail" with
//	the per-stream counts attached.
func Fail(
	testID string,
	mtu int,
	reason string,
	streams []StreamReport,
	routeRemoved bool,
	metricsSamples uint64,
	counters []LinkDelta,
) Result {
	if reason == "" {
		return NotMeasured(testID, mtu, "failure reason missing")
	}

	return Result{
		TestID:              testID,
		MTU:                 mtu,
		Status:              StatusFail,
		Reason:              reason,
		Streams:             streams,
		RouteRemoved:        routeRemoved,
		RouteRemovedAfter:   0,
		MetricsSamples:      metricsSamples,
		HostCounters:        counters,
		CardMetrics:         nil,
		CardMetricsTimeline: nil,
		Throughput:          nil,
		HostResources:       nil,
		CardResources:       nil,
	}
}

// NotMeasured builds an unmeasured Result when
// data or preconditions are missing.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	Run and Evaluate (engine.go)
//
// What it does:
//  1. Records the missing-data reason under
//     StatusNotMeasured.
//
// Example:
//
//	A missing card-metrics sample produces status
//	"not_measured" with the failure reason.
func NotMeasured(testID string, mtu int, reason string) Result {
	if reason == "" {
		reason = "measurement unavailable"
	}

	return Result{
		TestID:              testID,
		MTU:                 mtu,
		Status:              StatusNotMeasured,
		Reason:              reason,
		Streams:             nil,
		RouteRemoved:        false,
		RouteRemovedAfter:   0,
		MetricsSamples:      0,
		HostCounters:        nil,
		CardMetrics:         nil,
		CardMetricsTimeline: nil,
		Throughput:          nil,
		HostResources:       nil,
		CardResources:       nil,
	}
}
