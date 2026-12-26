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
	OVS                       *ovsconfig.Config
	ControlSocket             string
	CollectorFailureThreshold int
	ReadRuntime               func() *RuntimeMetrics
	ReadBGP                   func(context.Context) *BGPMetrics
}

// Service polls native structured telemetry sources on the configured interval,
// evaluates threshold alerts directly via notify.Notifier, and publishes each
// Snapshot to its sink.
type Service struct {
	mu       sync.Mutex
	cfg      ServiceConfig
	sink     SnapshotSink
	alerts   notify.Notifier
	tracker  *CollectorFailureTracker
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
	service.tracker = NewCollectorFailureTracker(cfg.CollectorFailureThreshold)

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

	outcomes := collectSwitchAndConntrack(sampleCtx, cfg.OVS, metricsCfg, cfg.ControlSocket, &snap)

	if cfg.ReadRuntime != nil {
		snap.Runtime = cfg.ReadRuntime()
	}

	if cfg.ReadBGP != nil {
		snap.BGP = cfg.ReadBGP(sampleCtx)
	}

	finalizeSnapshot(
		sampleCtx,
		s.alerts,
		metricsCfg.Alerts,
		s.tracker,
		outcomes,
		prev,
		&snap,
		collectedAt,
	)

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
	controlSocketOverride string,
	snap *Snapshot,
) map[string]string {
	outcomes := make(map[string]string)

	var ovsMetrics OVSSwitchMetrics
	ovsMetrics.Bridge = ovsCfg.Bridge

	var datapathID string
	if ovsCfg.Socket != "" {
		ovsdbSample, ovsdbErr := CollectOVSDB(ctx, ovsCfg.Socket, ovsCfg.Bridge)
		if ovsdbErr != nil {
			recordCollectorError(snap, outcomes, "ovsdb", ovsdbErr)
		} else {
			outcomes["ovsdb"] = ""
			if ovsdbSample != nil {
				datapathID = ovsdbSample.DatapathID
				ovsMetrics.OtherConfig = ovsdbSample.OtherConfig
				mergeOVSDBIntoPorts(ovsdbSample, &snap.Ports)
			}
		}
	}

	if ovsCfg.OpenFlow != nil && ovsCfg.OpenFlow.Socket != "" {
		ofSample, ofErr := CollectOpenFlow(ctx, ovsCfg.OpenFlow.Socket, datapathID)
		if ofErr != nil {
			recordCollectorError(snap, outcomes, "openflow", ofErr)
		} else {
			outcomes["openflow"] = ""
			if ofSample != nil {
				ovsMetrics.OpenFlowCollected = true
				ovsMetrics.Groups = ofSample.Groups
				ovsMetrics.Tables = ofSample.Tables
				ovsMetrics.LearnedTable6Entries = ofSample.LearnedTable6Entries
				ovsMetrics.TotalFlowPackets = ofSample.TotalFlowPackets
				ovsMetrics.TotalFlowBytes = ofSample.TotalFlowBytes
				mergeOpenFlowIntoPorts(ofSample, &snap.Ports)
			}
		}
	}

	collectOVSControlData(
		ctx,
		ovsCfg,
		metricsCfg,
		controlSocketOverride,
		&ovsMetrics,
		snap,
		outcomes,
	)

	if snap.Host != nil {
		ovsMetrics.CTCleanCPUTicks = snap.Host.CTCleanCPUTicks
	}

	snap.OVS = &ovsMetrics

	return outcomes
}

func collectOVSControlData(
	ctx context.Context,
	ovsCfg *ovsconfig.Config,
	metricsCfg *ovsconfig.MetricsConfig,
	controlSocketOverride string,
	ovsMetrics *OVSSwitchMetrics,
	snap *Snapshot,
	outcomes map[string]string,
) {
	ctlSocket := controlSocketOverride
	if ctlSocket == "" {
		hasSocket := ovsCfg.Socket != "" || (ovsCfg.OpenFlow != nil && ovsCfg.OpenFlow.Socket != "")
		if !hasSocket {
			return
		}

		resolved, err := ResolveOVSControlSocket(ctx, ovsCfg)
		if err != nil {
			recordCollectorError(snap, outcomes, "ovs_datapath", err)
			recordCollectorError(snap, outcomes, "conntrack", err)

			return
		}

		ctlSocket = resolved
	}

	dpSample, dpErr := CollectOVSDatapath(ctx, ctlSocket)
	if dpErr != nil {
		recordCollectorError(snap, outcomes, "ovs_datapath", dpErr)
	} else {
		outcomes["ovs_datapath"] = ""
		ovsMetrics.Datapath = dpSample
	}

	ctSample, ctErr := CollectOVSConntrack(
		ctx,
		ctlSocket,
		metricsCfg.ConntrackLimit,
		metricsCfg.NATPortLimit,
	)
	if ctErr != nil {
		recordCollectorError(snap, outcomes, "conntrack", ctErr)
	} else {
		outcomes["conntrack"] = ""
		snap.Conntrack = ctSample
	}

	if pmdThreads, pmdErr := CollectOVSPMDStats(ctx, ctlSocket); pmdErr == nil &&
		len(pmdThreads) > 0 {
		ovsMetrics.PMDThreads = pmdThreads
	}
}

func recordCollectorError(snap *Snapshot, outcomes map[string]string, name string, err error) {
	msg := err.Error()
	outcomes[name] = msg
	snap.Warnings = append(snap.Warnings, name+": "+msg)
	if snap.CollectorErrors == nil {
		snap.CollectorErrors = make(map[string]string)
	}

	snap.CollectorErrors[name] = msg
}

func finalizeSnapshot(
	ctx context.Context,
	notifier notify.Notifier,
	alertCfg *ovsconfig.MetricsAlertsConfig,
	tracker *CollectorFailureTracker,
	collectorOutcomes map[string]string,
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

	if snap.OVS != nil && len(snap.OVS.PMDThreads) > 0 {
		var prevPMD []PMDThreadMetric
		if prev != nil && prev.OVS != nil {
			prevPMD = prev.OVS.PMDThreads
		}

		ApplyPMDThreadPercents(prevPMD, snap.OVS.PMDThreads)
	}

	snap.Summary = BuildSummary(snap, prev, elapsed)
	snap.ActiveAlerts = EvaluateAlertsWithTracker(
		ctx,
		notifier,
		alertCfg,
		*snap,
		tracker,
		collectorOutcomes,
		collectedAt,
	)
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
