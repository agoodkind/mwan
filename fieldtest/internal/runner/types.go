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
	"net/netip"
	"time"
)

const (
	maxDSCP       = 63
	dscpShiftBits = 2
	maxVLANID     = 4094
)

var (
	errDSCPOutOfRange    = errors.New("DSCP value exceeds 6-bit maximum (63)")
	errVLANParentMissing = errors.New("VLAN port requires ParentLink")
	errVLANIDInvalid     = errors.New("VLAN port requires VLANID in range 1..4094")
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
	Name     string `json:"name"`
	SendNS   string `json:"send_ns"`
	RecvNS   string `json:"recv_ns"`
	Packet   Packet `json:"packet"`
	Expected Packet `json:"expected"`
	RatePPS  int    `json:"rate_pps"`
	ReplyTo  string `json:"reply_to,omitempty"`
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

// ThroughputSpec configures one iperf3
// throughput measurement across two load-host
// network namespaces.
type ThroughputSpec struct {
	Protocol        string        `json:"protocol"`
	Bidirectional   bool          `json:"bidirectional"`
	ParallelStreams int           `json:"parallel_streams"`
	Duration        time.Duration `json:"duration"`
	Bitrate         string        `json:"bitrate,omitempty"`
	ServerNS        string        `json:"server_ns"`
	ServerBind      string        `json:"server_bind"`
	ClientNS        string        `json:"client_ns"`
	TargetAddr      string        `json:"target_addr"`
	Port            int           `json:"port"`
	UploadLink      string        `json:"upload_link"`
	DownloadLink    string        `json:"download_link"`
}

// ThroughputReport records measured Mbps, packet
// rates, and loss or retransmit counts from one
// iperf3 run.
type ThroughputReport struct {
	Protocol          string  `json:"protocol"`
	DurationSeconds   float64 `json:"duration_seconds"`
	UploadMbps        float64 `json:"upload_mbps"`
	DownloadMbps      float64 `json:"download_mbps"`
	TotalMbps         float64 `json:"total_mbps"`
	UploadPPS         float64 `json:"upload_pps"`
	DownloadPPS       float64 `json:"download_pps"`
	TotalPPS          float64 `json:"total_pps"`
	UploadRetransmits uint64  `json:"upload_retransmits,omitempty"`
	UDPLostPackets    uint64  `json:"udp_lost_packets,omitempty"`
	UDPPackets        uint64  `json:"udp_packets,omitempty"`
}

// LinkDelta records packet counter changes on
// one load-host interface during a test run.
type LinkDelta struct {
	Namespace string    `json:"namespace"`
	Link      string    `json:"link"`
	Delta     LinkStats `json:"delta"`
}

// CardMetricsSample records one GetCardMetrics
// sample with explicit measurement presence
// flags decoded from snapshot_json.
type CardMetricsSample struct {
	SampleSequence           uint64   `json:"sample_sequence"`
	ChipSharePercent         uint32   `json:"chip_share_percent"`
	ChipShareMeasured        bool     `json:"chip_share_measured"`
	DPFlowsTotal             uint64   `json:"dp_flows_total"`
	DPFlowsOffloaded         uint64   `json:"dp_flows_offloaded"`
	DPFlowsOffloadedMeasured bool     `json:"dp_flows_offloaded_measured"`
	DPFlowsSoftware          uint64   `json:"dp_flows_software"`
	SWPacketsPerSec          uint64   `json:"sw_packets_per_sec"`
	StuckDropFlows           uint32   `json:"stuck_drop_flows"`
	StuckDropFlowsMeasured   bool     `json:"stuck_drop_flows_measured"`
	ChipInternalOOBTotal     uint64   `json:"chip_internal_oob_total"`
	HairpinOOBTotal          uint64   `json:"hairpin_oob_total"`
	IntervalCardDrops        uint64   `json:"interval_card_drops"`
	ActiveAlerts             []string `json:"active_alerts,omitempty"`
}

// OffloadCheck defines hardware-offload pass
// criteria evaluated against the post-traffic
// CardMetricsSample.
type OffloadCheck struct {
	RequireOffloadedFlows bool
	MinChipSharePercent   uint32
	MaxStuckDropFlows     uint32
	AllowAlerts           []string
}

// CardMetricsReport pairs pre-traffic and
// post-traffic card metrics samples with
// computed OOB deltas and the offload verdict.
type CardMetricsReport struct {
	Before               CardMetricsSample `json:"before"`
	After                CardMetricsSample `json:"after"`
	DeltaChipInternalOOB uint64            `json:"delta_chip_internal_oob"`
	DeltaHairpinOOB      uint64            `json:"delta_hairpin_oob"`
	OffloadVerified      bool              `json:"offload_verified"`
	FailureReason        string            `json:"failure_reason,omitempty"`
}

// Result is the structured outcome of running
// one Test at one MTU.
type Result struct {
	TestID         string             `json:"test_id"`
	MTU            int                `json:"mtu"`
	Status         Status             `json:"status"`
	Reason         string             `json:"reason,omitempty"`
	Streams        []StreamReport     `json:"streams,omitempty"`
	RouteRemoved   bool               `json:"route_removed"`
	MetricsSamples uint64             `json:"metrics_samples"`
	HostCounters   []LinkDelta        `json:"host_counters,omitempty"`
	CardMetrics    *CardMetricsReport `json:"card_metrics,omitempty"`
	Throughput     *ThroughputReport  `json:"throughput,omitempty"`
}

// HostRoute is one static route on the load host.
type HostRoute struct {
	Dst netip.Prefix
	Via netip.Addr
}

// HostPort declares one test port on the load
// host. For physical ports, SetupNetwork creates
// Namespace and moves Link into it. When VLANID
// and ParentLink are set, SetupNetwork creates an
// 802.1Q VLAN subinterface named Link on
// ParentLink inside Namespace. An empty MAC keeps
// the existing hardware address.
type HostPort struct {
	Namespace     string
	Link          string
	ParentLink    string
	VLANID        uint16
	MAC           string
	Addrs         []netip.Prefix
	LoopbackAddrs []netip.Prefix
	Routes        []HostRoute
}

// ValidateHostPort checks that physical and VLAN
// HostPort fields are consistent.
//
// Callstack: cli > runner > host > [types]
//
// Called by:
//
//	SetupNetwork (internal/host/setup_linux.go)
//
// What it does:
//  1. Accepts physical ports with both ParentLink
//     and VLANID unset.
//  2. Requires both ParentLink and a 1..4094
//     VLANID when either VLAN field is set.
//
// Example:
//
//	HostPort{Link: "nic0.100", ParentLink: "nic0",
//	VLANID: 100} passes validation.
func ValidateHostPort(port HostPort) error {
	if port.VLANID == 0 && port.ParentLink == "" {
		return nil
	}

	if port.ParentLink == "" {
		slog.Error("VLAN port missing parent link", "link", port.Link, "err", errVLANParentMissing)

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

// Host abstracts Linux load-host operations so
// the engine stays testable without root.
type Host interface {
	VerifyMgmtRoute(target string, forbiddenLinks []string) error
	SetupNetwork(ctx context.Context, ports []HostPort) (Undo, error)
	StartBIRD(ctx context.Context, nsName string, config []byte) (Undo, error)
	WaitRoute(ctx context.Context, nsName string, prefix netip.Prefix) error
	LinkSpeedMbps(nsName string, linkName string) (uint32, error)
	SetMTU(nsName string, linkName string, mtu int) (int, error)
	LinkCounters(nsName string, linkName string) (LinkStats, error)
	WatchRoute(
		ctx context.Context,
		nsName string,
		prefix netip.Prefix,
	) (<-chan RouteEvent, error)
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
}

// Gateway abstracts gateway gRPC and SSH
// operations for a fieldtest run.
type Gateway interface {
	InstallConfig(ctx context.Context, config GatewayConfig) (Undo, error)
	LoadedNetworkHash(ctx context.Context) (string, error)
	WaitHealthy(ctx context.Context) error
	CardMetrics(ctx context.Context) (CardMetricsSample, error)
	RestartDaemon(ctx context.Context) error
}

// Test declares one self-contained gateway
// fieldtest scenario.
type Test struct {
	ID             string
	Summary        string
	SkipGateway    bool
	Gateway        GatewayConfig
	Ports          []HostPort
	BIRDConfig     []byte
	RequiredRoutes []netip.Prefix
	WatchNS        string
	WatchedRoute   netip.Prefix
	MTUs           []int
	Streams        []Stream
	Throughput     *ThroughputSpec
	Offload        *OffloadCheck
	Action         func(ctx context.Context, gw Gateway) error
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
		TestID:         testID,
		MTU:            mtu,
		Status:         StatusPass,
		Reason:         "",
		Streams:        streams,
		RouteRemoved:   false,
		MetricsSamples: metricsSamples,
		HostCounters:   counters,
		CardMetrics:    nil,
		Throughput:     nil,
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
		TestID:         testID,
		MTU:            mtu,
		Status:         StatusFail,
		Reason:         reason,
		Streams:        streams,
		RouteRemoved:   routeRemoved,
		MetricsSamples: metricsSamples,
		HostCounters:   counters,
		CardMetrics:    nil,
		Throughput:     nil,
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
		TestID:         testID,
		MTU:            mtu,
		Status:         StatusNotMeasured,
		Reason:         reason,
		Streams:        nil,
		RouteRemoved:   false,
		MetricsSamples: 0,
		HostCounters:   nil,
		CardMetrics:    nil,
		Throughput:     nil,
	}
}
