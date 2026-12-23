package cardmetrics

// Polling Service runs periodic native card, OVSDB, OpenFlow 1.5, and
// conntrack telemetry sampling on the operator-configured interval using Go
// standard library timers and publishes each Snapshot to its sink.
//
// Example:
//
//	Input:  OVS config with metrics.interval-millis 1000 and alerts configured
//	Output: periodic Snapshot delivered to sink and threshold alerts evaluated

import (
	"context"
	"sync"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/notify"
)

// SnapshotSink receives each completed Snapshot produced by Service.
type SnapshotSink func(Snapshot)

// ServiceConfig configures one cardmetrics polling Service from the active OVS
// configuration and optional in-process runtime and BGP telemetry readers.
type ServiceConfig struct {
	OVS         *ovsconfig.Config
	ReadRuntime func() *RuntimeMetrics
	ReadBGP     func(context.Context) *BGPMetrics
}

// Service polls native structured telemetry sources on the configured interval,
// evaluates threshold alerts directly via notify.Notifier, and publishes each
// Snapshot to its sink.
type Service struct {
	mu       sync.Mutex
	cfg      ServiceConfig
	sink     SnapshotSink
	alerts   notify.Notifier
	prev     *Snapshot
	sequence uint64
}

// NewService constructs a cardmetrics polling Service for cfg, publishing each
// Snapshot to sink and evaluating alerts directly against notifier.
//
// Example:
//
//	Input:  ServiceConfig with OVS metrics interval 1000 ms, SnapshotSink, notify.Notifier
//	Output: ready Service that polls when Run is invoked
func NewService(cfg ServiceConfig, sink SnapshotSink, notifier notify.Notifier) *Service {
	var service Service
	service.cfg = cfg
	service.sink = sink
	service.alerts = notifier

	return &service
}

// Run collects an initial telemetry sample and polls on the configured
// interval until ctx is canceled.
//
// When OVS metrics configuration is absent or interval-millis is zero, Run
// blocks until ctx is canceled without starting any ticker.
//
// Example:
//
//	Input:  context canceled after 3 seconds with 1000 ms interval
//	Output: initial sample plus periodic samples published until cancellation
func (s *Service) Run(ctx context.Context) error {
	interval := s.interval()
	if interval <= 0 {
		<-ctx.Done()

		return nil
	}

	initial := time.NewTimer(0)
	defer func() { _ = initial.Stop() }()

	select {
	case <-ctx.Done():
		return nil
	case tickTime := <-initial.C:
		s.SampleOnce(ctx, tickTime)
	}

	ticker := time.NewTicker(interval)
	defer func() { ticker.Stop() }()

	for {
		select {
		case <-ctx.Done():
			return nil
		case tickTime := <-ticker.C:
			s.SampleOnce(ctx, tickTime)
		}
	}
}

// SampleOnce collects one complete Snapshot at collectedAt using the active
// configuration, evaluates threshold alerts, and delivers the result to sink.
//
// Example:
//
//	Input:  context and sample timestamp
//	Output: Snapshot with merged host, OVSDB, OpenFlow, conntrack, and alert fields
func (s *Service) SampleOnce(ctx context.Context, collectedAt time.Time) Snapshot {
	s.mu.Lock()
	cfg := s.cfg
	prev := s.prev
	s.sequence++
	seq := s.sequence
	s.mu.Unlock()

	var snap Snapshot
	snap.CollectedAt = collectedAt
	snap.SampleSequence = seq

	if cfg.OVS == nil || cfg.OVS.Metrics == nil {
		return snap
	}

	metricsCfg := cfg.OVS.Metrics
	snap.Bridge = cfg.OVS.Bridge
	snap.IntervalMillis = metricsCfg.IntervalMillis

	timeout := time.Duration(metricsCfg.IntervalMillis) * time.Millisecond
	sampleCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	hostCfg := buildHostCollectorConfig(cfg.OVS, metricsCfg)
	hostSample := CollectHost(sampleCtx, hostCfg)
	snap.Ports = hostSample.Ports
	snap.Chips = hostSample.Chips
	snap.DPDK = hostSample.DPDK
	snap.Host = hostSample.Host
	snap.Warnings = append(snap.Warnings, hostSample.Warnings...)

	collectSwitchAndConntrack(sampleCtx, cfg.OVS, metricsCfg, &snap)

	if cfg.ReadRuntime != nil {
		snap.Runtime = cfg.ReadRuntime()
	}

	if cfg.ReadBGP != nil {
		snap.BGP = cfg.ReadBGP(sampleCtx)
	}

	finalizeSnapshot(sampleCtx, s.alerts, metricsCfg.Alerts, prev, &snap, collectedAt)

	s.mu.Lock()
	copied := snap
	s.prev = &copied
	s.mu.Unlock()

	if s.sink != nil {
		s.sink(snap)
	}

	return snap
}

func collectSwitchAndConntrack(
	ctx context.Context,
	ovsCfg *ovsconfig.Config,
	metricsCfg *ovsconfig.MetricsConfig,
	snap *Snapshot,
) {
	var ovsMetrics OVSSwitchMetrics
	ovsMetrics.Bridge = ovsCfg.Bridge

	var datapathID string
	ovsdbSample, ovsdbErr := CollectOVSDB(ctx, ovsCfg.Socket, ovsCfg.Bridge)
	if ovsdbErr != nil {
		snap.Warnings = append(snap.Warnings, "ovsdb: "+ovsdbErr.Error())
	} else if ovsdbSample != nil {
		datapathID = ovsdbSample.DatapathID
		ovsMetrics.OtherConfig = ovsdbSample.OtherConfig
		mergeOVSDBIntoPorts(ovsdbSample, &snap.Ports)
	}

	if ovsCfg.OpenFlow != nil && ovsCfg.OpenFlow.Socket != "" {
		ofSample, ofErr := CollectOpenFlow(ctx, ovsCfg.OpenFlow.Socket, datapathID)
		if ofErr != nil {
			snap.Warnings = append(snap.Warnings, "openflow: "+ofErr.Error())
		} else if ofSample != nil {
			ovsMetrics.Groups = ofSample.Groups
			ovsMetrics.Tables = ofSample.Tables
			ovsMetrics.LearnedTable6Entries = ofSample.LearnedTable6Entries
			ovsMetrics.TotalFlowPackets = ofSample.TotalFlowPackets
			ovsMetrics.TotalFlowBytes = ofSample.TotalFlowBytes
			mergeOpenFlowIntoPorts(ofSample, &snap.Ports)
		}
	}

	if snap.Host != nil {
		ovsMetrics.CTCleanCPUTicks = snap.Host.CTCleanCPUTicks
	}

	snap.OVS = &ovsMetrics

	ctSample, ctErr := CollectConntrack(ctx, metricsCfg.ConntrackLimit, metricsCfg.NATPortLimit)
	if ctErr != nil {
		snap.Warnings = append(snap.Warnings, "conntrack: "+ctErr.Error())
	} else {
		snap.Conntrack = ctSample
	}
}

func finalizeSnapshot(
	ctx context.Context,
	notifier notify.Notifier,
	alertCfg *ovsconfig.MetricsAlertsConfig,
	prev *Snapshot,
	snap *Snapshot,
	collectedAt time.Time,
) {
	var elapsed time.Duration
	if prev != nil {
		elapsed = collectedAt.Sub(prev.CollectedAt)
		if prev.Host != nil && snap.Host != nil {
			ApplyCoreCPUPercents(prev.Host.CPUCores, snap.Host.CPUCores)
			applyCTCleanPercent(prev.Host, snap.Host, snap.OVS, elapsed)
		}
	}

	snap.Summary = BuildSummary(snap, prev, elapsed)
	snap.ActiveAlerts = EvaluateAlerts(ctx, notifier, alertCfg, *snap, collectedAt)
}

func (s *Service) interval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cfg.OVS == nil || s.cfg.OVS.Metrics == nil || s.cfg.OVS.Metrics.IntervalMillis == 0 {
		return 0
	}

	return time.Duration(s.cfg.OVS.Metrics.IntervalMillis) * time.Millisecond
}

func buildHostCollectorConfig(
	ovsCfg *ovsconfig.Config,
	metricsCfg *ovsconfig.MetricsConfig,
) HostCollectorConfig {
	var out HostCollectorConfig
	out.LocalInterfaces = metricsCfg.LocalInterfaces
	out.DPDKTelemetrySocket = metricsCfg.DPDKTelemetrySocket
	out.HwmonTempPath = metricsCfg.HwmonTempPath

	for _, port := range ovsCfg.Ports {
		var target HostPortTarget
		target.Name = port.Name
		target.Kind = port.Type

		for _, opt := range port.Options {
			if opt.Name == "dpdk-devargs" {
				target.DPDKDevArgs = opt.Value

				break
			}
		}

		out.Ports = append(out.Ports, target)
	}

	return out
}

func mergeOVSDBIntoPorts(sample *OVSDBSample, ports *[]PortMetrics) {
	if sample == nil {
		return
	}

	index := make(map[string]int, len(*ports))

	for idx, port := range *ports {
		index[port.Name] = idx
	}

	for name, info := range sample.Interfaces {
		idx, found := index[name]
		if !found {
			var port PortMetrics
			port.Name = name
			port.Kind = info.Type
			idx = len(*ports)
			*ports = append(*ports, port)
			index[name] = idx
		}

		(*ports)[idx].OVSLinkState = info.LinkState
		(*ports)[idx].MTU = info.MTU
		(*ports)[idx].MTURequest = info.MTURequest
		(*ports)[idx].BFDStatus = info.BFDStatus
		(*ports)[idx].OVSStatistics = info.Statistics
	}
}

func mergeOpenFlowIntoPorts(sample *OpenFlowSample, ports *[]PortMetrics) {
	if sample == nil {
		return
	}

	for idx := range *ports {
		if state, found := sample.Ports[(*ports)[idx].Name]; found {
			(*ports)[idx].OpenFlowLive = new(state.Live)
		}
	}
}

func applyCTCleanPercent(
	prevHost *HostMetrics,
	currHost *HostMetrics,
	ovsMetrics *OVSSwitchMetrics,
	elapsed time.Duration,
) {
	if elapsed <= 0 {
		return
	}

	deltaTicks := ComputeDelta(prevHost.CTCleanCPUTicks, currHost.CTCleanCPUTicks)
	pct := (float64(deltaTicks) / (elapsed.Seconds() * float64(linuxClockTicksPerSec))) *
		float64(percentScale)
	currHost.CTCleanCPUPercent = pct
	if ovsMetrics != nil {
		ovsMetrics.CTCleanCPUPercent = pct
	}
}
