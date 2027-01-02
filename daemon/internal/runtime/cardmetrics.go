package runtime

// Card metrics runtime lifecycle management starts, reloads, and stops the
// native cardmetrics polling service alongside the daemon controller,
// storing snapshots in wanstate and evaluating alerts via notify.
//
// Example:
//
//	Input:  network.json with OVS metrics interval-millis 1000
//	Output: cardmetrics.Service polling into wanstate until daemon shutdown

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/docatelemetry"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/host"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/openflow"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/otlp"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/ovsdb"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/ovsdpctl"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/ovsmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/prometheus"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/networkload"
)

const otlpShutdownTimeout = 5 * time.Second

type cardMetricsRunner struct {
	mu             sync.Mutex
	logger         *slog.Logger
	liveState      *wanstate.Store
	notifier       notify.Notifier
	bgpSpeaker     *ibgp.Speaker
	currentOVS     func() *ovsconfig.Config
	currentMetrics func() config.MetricsSection
	otlpPub        *otlp.Adapter
	promSrv        *prometheus.Server
	cancel         context.CancelFunc
	done           chan struct{}
	reloadMu       sync.Mutex
	reloadCancel   context.CancelFunc
	reloadWake     chan struct{}
	reloadDone     chan struct{}
	reloadStopped  bool
	reloadPending  bool
}

func newCardMetricsRunner(
	logger *slog.Logger,
	liveState *wanstate.Store,
	notifier notify.Notifier,
	bgpSpeaker *ibgp.Speaker,
	currentOVS func() *ovsconfig.Config,
	currentMetrics func() config.MetricsSection,
) *cardMetricsRunner {
	var runner cardMetricsRunner
	runner.logger = logger
	runner.liveState = liveState
	runner.notifier = notifier
	runner.bgpSpeaker = bgpSpeaker
	runner.currentOVS = currentOVS
	runner.currentMetrics = currentMetrics

	return &runner
}

func (*cardMetricsRunner) Name() string {
	return "card-metrics"
}

func (r *cardMetricsRunner) Configured() bool {
	if r == nil || r.currentOVS == nil {
		return false
	}

	ovsCfg := r.currentOVS()

	return ovsCfg != nil && ovsCfg.Metrics != nil && ovsCfg.Metrics.IntervalMillis > 0
}

func (r *cardMetricsRunner) Start(ctx context.Context) {
	r.reloadMu.Lock()
	r.reloadStopped = false
	r.reloadMu.Unlock()

	r.restartService(ctx)
}

func (r *cardMetricsRunner) RequestReload(ctx context.Context) {
	r.reloadMu.Lock()
	if r.reloadStopped {
		r.reloadMu.Unlock()

		return
	}

	if r.reloadWake == nil {
		r.startReloadCoordinatorLocked(ctx)
	}

	r.reloadPending = true
	select {
	case r.reloadWake <- struct{}{}:
	default:
	}

	r.reloadMu.Unlock()
}

func (r *cardMetricsRunner) Stop(ctx context.Context) {
	r.reloadMu.Lock()
	r.reloadStopped = true
	reloadCancel := r.reloadCancel
	reloadDone := r.reloadDone
	r.reloadCancel = nil
	r.reloadWake = nil
	r.reloadDone = nil
	r.reloadPending = false
	r.reloadMu.Unlock()

	if reloadCancel != nil {
		reloadCancel()
	}

	if reloadDone != nil {
		<-reloadDone
	}

	r.stopService(ctx)
}

func (r *cardMetricsRunner) startReloadCoordinatorLocked(parent context.Context) {
	if r.reloadCancel != nil {
		return
	}

	reloadCtx, cancel := context.WithCancel(parent)
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	r.reloadCancel = cancel
	r.reloadWake = wake
	r.reloadDone = done

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(
					reloadCtx,
					"daemon: card-metrics reload coordinator panicked",
					"err",
					recovered,
				)
			}
		}()

		r.runReloadLoop(reloadCtx, wake)
	}()
}

func (r *cardMetricsRunner) runReloadLoop(ctx context.Context, wake <-chan struct{}) {
	for {
		if !r.takeReloadPending() {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}

		if ctx.Err() != nil {
			return
		}

		r.restartService(ctx)
	}
}

func (r *cardMetricsRunner) takeReloadPending() bool {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	pending := r.reloadPending
	r.reloadPending = false

	return pending
}

func (r *cardMetricsRunner) restartService(ctx context.Context) {
	r.stopService(ctx)

	if r.currentOVS == nil {
		return
	}

	ovsCfg := r.currentOVS()
	if ovsCfg == nil || ovsCfg.Metrics == nil || ovsCfg.Metrics.IntervalMillis == 0 {
		if r.liveState != nil {
			r.liveState.SetCardMetrics(nil)
		}

		return
	}

	clonedCfg := cloneOVSConfigForMetrics(ovsCfg)
	var svcCfg cardmetrics.ServiceConfig
	svcCfg.OVS = clonedCfg
	svcCfg.Host = host.New()
	svcCfg.OVSDB = ovsdb.New()
	svcCfg.OpenFlow = openflow.New()
	svcCfg.SwitchTelemetry = buildSwitchTelemetrySource(clonedCfg)
	svcCfg.ReadRuntime = func() *cardmetrics.RuntimeMetrics {
		return readRuntimeCardMetrics(clonedCfg, r.liveState)
	}
	svcCfg.ReadBGP = func(sampleCtx context.Context) *cardmetrics.BGPMetrics {
		return readBGPCardMetrics(sampleCtx, r.bgpSpeaker, r.liveState)
	}

	otlpPub := r.initOTLPPublisher(ctx)
	promSrv := r.initPrometheusServer(ctx)
	if otlpPub != nil {
		svcCfg.Publishers = append(svcCfg.Publishers, otlpPub)
	}

	if promSrv != nil {
		svcCfg.Publishers = append(svcCfg.Publishers, promSrv)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	sink := func(snap cardmetrics.Snapshot) {
		if r.liveState != nil {
			copied := snap
			r.liveState.SetCardMetrics(&copied)
		}
	}

	service := cardmetrics.NewService(svcCfg, sink, r.notifier)

	r.mu.Lock()
	r.otlpPub = otlpPub
	r.promSrv = promSrv
	r.cancel = cancel
	r.done = done
	r.mu.Unlock()

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("daemon: card-metrics service panicked", "err", recovered)
			}
		}()

		if err := service.Run(runCtx); err != nil && r.logger != nil {
			r.logger.WarnContext(runCtx, "daemon: card-metrics service stopped", "err", err)
		}
	}()
}

func (r *cardMetricsRunner) initOTLPPublisher(ctx context.Context) *otlp.Adapter {
	if r.currentMetrics == nil {
		return nil
	}

	metricsCfg := r.currentMetrics()
	if metricsCfg.OTLPEndpoint == "" {
		return nil
	}

	var otlpCfg cardmetrics.OTLPConfig
	otlpCfg.Endpoint = metricsCfg.OTLPEndpoint
	otlpCfg.Insecure = metricsCfg.OTLPInsecure

	pub, err := otlp.New(ctx, otlpCfg)
	if err != nil {
		if r.logger != nil {
			r.logger.WarnContext(
				ctx,
				"daemon: initialize OTLP card-metrics exporter failed",
				"endpoint",
				metricsCfg.OTLPEndpoint,
				"err",
				err,
			)
		}

		return nil
	}

	return pub
}

func (r *cardMetricsRunner) initPrometheusServer(ctx context.Context) *prometheus.Server {
	if r.currentMetrics == nil {
		return nil
	}

	metricsCfg := r.currentMetrics()
	if metricsCfg.PrometheusListen == "" {
		return nil
	}

	srv, err := prometheus.Start(ctx, metricsCfg.PrometheusListen)
	if err != nil {
		if r.logger != nil {
			r.logger.WarnContext(
				ctx,
				"daemon: start Prometheus card-metrics server failed",
				"listen",
				metricsCfg.PrometheusListen,
				"err",
				err,
			)
		}

		return nil
	}

	return srv
}

func (r *cardMetricsRunner) stopService(ctx context.Context) {
	r.mu.Lock()
	cancel := r.cancel
	done := r.done
	otlpPub := r.otlpPub
	promSrv := r.promSrv
	r.cancel = nil
	r.done = nil
	r.otlpPub = nil
	r.promSrv = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	if done != nil {
		<-done
	}

	if otlpPub == nil && promSrv == nil {
		return
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		otlpShutdownTimeout,
	)
	defer shutdownCancel()

	if otlpPub != nil {
		if err := otlpPub.Shutdown(shutdownCtx); err != nil && r.logger != nil {
			r.logger.WarnContext(
				shutdownCtx,
				"daemon: shutdown OTLP card-metrics exporter failed",
				"err",
				err,
			)
		}
	}

	if promSrv != nil {
		if err := promSrv.Shutdown(shutdownCtx); err != nil && r.logger != nil {
			r.logger.WarnContext(
				shutdownCtx,
				"daemon: shutdown Prometheus card-metrics server failed",
				"err",
				err,
			)
		}
	}
}

func buildSwitchTelemetrySource(ovsCfg *ovsconfig.Config) *switchTelemetryRouter {
	var httpSource *docatelemetry.Adapter
	if ovsCfg != nil && ovsCfg.Metrics != nil && ovsCfg.Metrics.DOCATelemetryEndpoint != "" {
		httpSource = docatelemetry.New(nil)
	}

	return &switchTelemetryRouter{
		httpSource: httpSource,
		primary:    ovsmetrics.New(),
		fallback:   ovsdpctl.New(),
		useDPCTL:   atomic.Bool{},
	}
}

type switchTelemetryRouter struct {
	httpSource *docatelemetry.Adapter
	primary    *ovsmetrics.Adapter
	fallback   *ovsdpctl.Adapter
	useDPCTL   atomic.Bool
}

func (s *switchTelemetryRouter) CollectSwitchTelemetry(
	ctx context.Context,
	req cardmetrics.SwitchTelemetryRequest,
) (*cardmetrics.SwitchTelemetrySample, error) {
	if s.httpSource != nil {
		sample, err := s.httpSource.CollectSwitchTelemetry(ctx, req)
		if err != nil {
			slog.WarnContext(ctx, "daemon: collect doca-telemetry HTTP failed", "err", err)

			return nil, fmt.Errorf("collect doca-telemetry HTTP: %w", err)
		}

		return sample, nil
	}

	if s.useDPCTL.Load() {
		sample, err := s.fallback.CollectSwitchTelemetry(ctx, req)
		if err != nil {
			slog.WarnContext(ctx, "daemon: collect dpctl switch telemetry failed", "err", err)

			return nil, fmt.Errorf("collect dpctl switch telemetry: %w", err)
		}

		return sample, nil
	}

	sample, err := s.primary.CollectSwitchTelemetry(ctx, req)
	if err == nil {
		return sample, nil
	}

	if errors.Is(err, ovsmetrics.ErrUnsupported) {
		s.useDPCTL.Store(true)

		fallbackSample, fbErr := s.fallback.CollectSwitchTelemetry(ctx, req)
		if fbErr != nil {
			slog.WarnContext(ctx, "daemon: collect dpctl fallback telemetry failed", "err", fbErr)

			return nil, fmt.Errorf("collect dpctl fallback telemetry: %w", fbErr)
		}

		return fallbackSample, nil
	}

	slog.WarnContext(ctx, "daemon: collect metrics/show switch telemetry failed", "err", err)

	return nil, fmt.Errorf("collect metrics/show switch telemetry: %w", err)
}

func currentOVSConfig(store *networkload.Store) func() *ovsconfig.Config {
	return func() *ovsconfig.Config {
		if store == nil {
			return nil
		}

		loaded := store.Current()
		if loaded == nil {
			return nil
		}

		return loaded.OVS
	}
}

func cloneOVSConfigForMetrics(cfg *ovsconfig.Config) *ovsconfig.Config {
	if cfg == nil {
		return nil
	}

	copied := *cfg
	copied.Metrics = cfg.Metrics.Clone()
	copied.Ports = slices.Clone(cfg.Ports)

	return &copied
}

func readRuntimeCardMetrics(
	ovsCfg *ovsconfig.Config,
	liveState *wanstate.Store,
) *cardmetrics.RuntimeMetrics {
	var out cardmetrics.RuntimeMetrics
	if ovsCfg != nil && ovsCfg.OpenFlow != nil {
		out.ExpectedRules = uint64(len(ovsCfg.OpenFlow.Flows))
	}

	if liveState == nil {
		return &out
	}

	out.Table0RefreshCount = liveState.Table0RefreshCount()

	snap := liveState.Snapshot()
	if snap.CardMetrics != nil && snap.CardMetrics.OVS != nil {
		for _, table := range snap.CardMetrics.OVS.Tables {
			out.InstalledRules += table.FlowCount
		}
	}

	out.HealthReadiness = make([]cardmetrics.InterfaceReadinessMetric, 0, len(snap.Connections))

	for _, conn := range snap.Connections {
		var readiness cardmetrics.InterfaceReadinessMetric
		readiness.Interface = conn.ActualName
		if readiness.Interface == "" {
			readiness.Interface = conn.ConfiguredName
		}

		readiness.IPv4PresentAtStart = len(conn.IPv4.Addresses) > 0
		readiness.IPv6PresentAtStart = len(conn.IPv6.Addresses) > 0

		for _, addr := range conn.IPv6.Addresses {
			if addr.Flags&netif.IFAFTentative != 0 {
				readiness.IPv6Tentative = true

				break
			}
		}

		out.HealthReadiness = append(out.HealthReadiness, readiness)
	}

	compareReadiness := func(
		left cardmetrics.InterfaceReadinessMetric,
		right cardmetrics.InterfaceReadinessMetric,
	) int {
		if left.Interface < right.Interface {
			return -1
		}

		if left.Interface > right.Interface {
			return 1
		}

		return 0
	}
	slices.SortFunc(out.HealthReadiness, compareReadiness)

	return &out
}

func readBGPCardMetrics(
	ctx context.Context,
	bgpSpeaker *ibgp.Speaker,
	liveState *wanstate.Store,
) *cardmetrics.BGPMetrics {
	var out cardmetrics.BGPMetrics

	if bgpSpeaker != nil {
		status := bgpSpeaker.Status(ctx)

		for _, peer := range status.Peers {
			var metric cardmetrics.BGPPeerMetric
			metric.Address = peer.Address
			metric.SessionState = peer.State
			metric.Established = peer.Established
			out.Peers = append(out.Peers, metric)
		}
	}

	if liveState != nil {
		snap := liveState.Snapshot()

		for _, sessions := range snap.BGPSessions {
			for _, session := range sessions {
				var metric cardmetrics.BGPPeerMetric
				metric.Address = session.Name
				metric.SessionState = session.FSMState
				metric.Established = session.Established
				metric.AdvertisedRoutes = clampUint32Len(len(session.Advertised))
				out.Peers = append(out.Peers, metric)
			}
		}
	}

	if len(out.Peers) == 0 {
		return nil
	}

	comparePeer := func(left cardmetrics.BGPPeerMetric, right cardmetrics.BGPPeerMetric) int {
		if left.Address < right.Address {
			return -1
		}

		if left.Address > right.Address {
			return 1
		}

		if left.SessionState < right.SessionState {
			return -1
		}

		if left.SessionState > right.SessionState {
			return 1
		}

		return 0
	}
	slices.SortFunc(out.Peers, comparePeer)

	return &out
}

func clampUint32Len(count int) uint32 {
	if count <= 0 {
		return 0
	}

	if uint64(count) > uint64(^uint32(0)) {
		return ^uint32(0)
	}

	return uint32(count)
}
