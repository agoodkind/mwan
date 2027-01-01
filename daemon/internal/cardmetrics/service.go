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
	retries  map[string]collectorRetry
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
	service.retries = make(map[string]collectorRetry)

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
	hostCfg := buildHostCollectorConfig(cfg.OVS, metricsCfg)
	hostCtx, cancelHost := context.WithTimeout(ctx, timeout)
	hostSample := CollectHost(hostCtx, hostCfg)
	cancelHost()
	snap.Ports = hostSample.Ports
	snap.Chips = hostSample.Chips
	snap.DPDK = hostSample.DPDK
	snap.Host = hostSample.Host
	snap.Warnings = append(snap.Warnings, hostSample.Warnings...)

	poll := switchPoll{snap: &snap, retries: s.retries, outcomes: make(map[string]string)}
	poll.collectSwitchAndConntrack(ctx, cfg.OVS, cfg.ControlSocket)

	if cfg.ReadRuntime != nil {
		snap.Runtime = cfg.ReadRuntime()
	}

	if cfg.ReadBGP != nil && ctx.Err() == nil {
		bgpCtx, cancelBGP := context.WithTimeout(ctx, timeout)
		snap.BGP = cfg.ReadBGP(bgpCtx)
		cancelBGP()
	}

	finalizeSnapshot(
		ctx,
		s.alerts,
		metricsCfg.Alerts,
		s.tracker,
		poll.outcomes,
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

func (poll switchPoll) collectSwitchAndConntrack(
	ctx context.Context,
	ovsCfg *ovsconfig.Config,
	controlSocketOverride string,
) {
	snap := poll.snap
	var ovsMetrics OVSSwitchMetrics
	ovsMetrics.Bridge = ovsCfg.Bridge

	var datapathID string
	if ovsCfg.Socket != "" {
		database := collect(
			ctx,
			poll,
			"ovsdb",
			func(ctx context.Context) (*OVSDBSample, error) {
				return CollectOVSDB(ctx, ovsCfg.Socket, ovsCfg.Bridge)
			},
		)
		if database != nil {
			datapathID = database.DatapathID
			ovsMetrics.OtherConfig = database.OtherConfig
			mergeOVSDBIntoPorts(database, &snap.Ports)
		}
	}

	if ovsCfg.OpenFlow != nil && ovsCfg.OpenFlow.Socket != "" {
		openFlow := collect(
			ctx,
			poll,
			"openflow",
			func(ctx context.Context) (*OpenFlowSample, error) {
				return CollectOpenFlow(ctx, ovsCfg.OpenFlow.Socket, datapathID)
			},
		)
		if openFlow != nil {
			ovsMetrics.OpenFlowCollected = true
			ovsMetrics.TableTotalsOnly = true
			ovsMetrics.Groups = openFlow.Groups
			ovsMetrics.Tables = openFlow.Tables
			mergeOpenFlowIntoPorts(openFlow, &snap.Ports)
		}
	}

	poll.collectOVSControlData(ctx, ovsCfg, controlSocketOverride, &ovsMetrics)

	if snap.Host != nil {
		ovsMetrics.CTCleanCPUTicks = snap.Host.CTCleanCPUTicks
	}

	snap.OVS = &ovsMetrics
}

func (poll switchPoll) collectOVSControlData(
	ctx context.Context,
	ovsCfg *ovsconfig.Config,
	ctlSocket string,
	ovsMetrics *OVSSwitchMetrics,
) {
	if ctlSocket == "" {
		hasSocket := ovsCfg.Socket != "" || (ovsCfg.OpenFlow != nil && ovsCfg.OpenFlow.Socket != "")
		if !hasSocket {
			return
		}

		resolved, err := ResolveOVSControlSocket(ctx, ovsCfg)
		if err != nil {
			recordCollectorError(poll.snap, poll.outcomes, "ovs_datapath", err)
			recordCollectorError(poll.snap, poll.outcomes, "conntrack", err)

			return
		}

		ctlSocket = resolved
	}

	ovsMetrics.Datapath = collect(
		ctx,
		poll,
		"ovs_datapath",
		func(ctx context.Context) (*OVSDatapathMetrics, error) {
			return CollectOVSDatapath(ctx, ctlSocket)
		},
	)

	poll.snap.Conntrack = collect(
		ctx,
		poll,
		"conntrack",
		func(ctx context.Context) (*ConntrackMetrics, error) {
			return CollectOVSConntrack(
				ctx,
				ctlSocket,
				ovsCfg.Metrics.ConntrackLimit,
				ovsCfg.Metrics.NATPortLimit,
			)
		},
	)

	if poll.snap.Conntrack != nil && poll.snap.Conntrack.AggregateOnly &&
		poll.snap.Conntrack.Total > 0 && ovsCfg.Metrics.Alerts != nil &&
		ovsCfg.Metrics.Alerts.ConntrackIPv6DestinationsMax != nil {
		poll.snap.Warnings = append(
			poll.snap.Warnings,
			"OVS connection totals cannot measure the distinct IPv6 destination threshold",
		)
	}

	ovsMetrics.PMDThreads = collect(
		ctx,
		poll,
		"pmd",
		func(ctx context.Context) ([]PMDThreadMetric, error) {
			return CollectOVSPMDStats(ctx, ctlSocket)
		},
	)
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
