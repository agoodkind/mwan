package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/health"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/observation"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
	"goodkind.io/mwan/daemon/internal/backends/ovsctl"
	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
	probebackend "goodkind.io/mwan/daemon/internal/backends/probe"
	"goodkind.io/mwan/daemon/internal/backends/telemetry"
	"goodkind.io/mwan/daemon/networkload"
)

const otlpShutdownTimeout = 5 * time.Second

type cardMetricsRunner struct {
	mu             sync.Mutex
	logger         *slog.Logger
	liveState      *wanstate.Store
	notifier       notify.Notifier
	bgpSpeaker     *bgpSpeakerHandle
	currentOVS     func() *ovsconfig.Config
	currentMetrics func() config.MetricsSection
	otlpPub        *telemetry.OTLPExporter
	promSrv        *telemetry.PrometheusServer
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
	bgpSpeaker *bgpSpeakerHandle,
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
	svcCfg.Host = telemetry.NewHost()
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

func (r *cardMetricsRunner) initOTLPPublisher(ctx context.Context) *telemetry.OTLPExporter {
	if r.currentMetrics == nil {
		return nil
	}

	metricsCfg := r.currentMetrics()
	if metricsCfg.OTLPEndpoint == "" {
		return nil
	}

	var otlpCfg telemetry.OTLPConfig
	otlpCfg.Endpoint = metricsCfg.OTLPEndpoint
	otlpCfg.Insecure = metricsCfg.OTLPInsecure

	pub, err := telemetry.NewOTLPExporter(ctx, otlpCfg)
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

func (r *cardMetricsRunner) initPrometheusServer(ctx context.Context) *telemetry.PrometheusServer {
	if r.currentMetrics == nil {
		return nil
	}

	metricsCfg := r.currentMetrics()
	if metricsCfg.PrometheusListen == "" {
		return nil
	}

	srv, err := telemetry.StartPrometheus(ctx, metricsCfg.PrometheusListen)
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
	var httpSource *telemetry.DOCATelemetryAdapter
	if ovsCfg != nil && ovsCfg.Metrics != nil && ovsCfg.Metrics.DOCATelemetryEndpoint != "" {
		httpSource = telemetry.NewDOCATelemetry(nil)
	}

	return &switchTelemetryRouter{
		httpSource: httpSource,
		primary:    ovsctl.NewMetrics(telemetry.ParsePrometheus),
		fallback:   ovsctl.NewDPCTL(),
		useDPCTL:   atomic.Bool{},
	}
}

type switchTelemetryRouter struct {
	httpSource *telemetry.DOCATelemetryAdapter
	primary    *ovsctl.MetricsAdapter
	fallback   *ovsctl.DPCTLAdapter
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

	if errors.Is(err, ovsctl.ErrMetricsShowUnsupported) {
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
			if addr.Flags&netstate.IFAFTentative != 0 {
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
	bgpSpeaker *bgpSpeakerHandle,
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

// HealthRunner manages the standalone WAN health probing service.
type HealthRunner struct {
	mod  atomic.Pointer[health.Module]
	stop context.CancelFunc
}

// HealthService returns the standalone WAN health probing service.
//
// Callstack: start > daemon > [health] > probes
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - health.New, Module.InitWithDependencies (in health)
//   - Module.TriggerStartupProbe (in health)
//   - Module.Reconfigure, Module.Wait (in health)
//
// What it does:
//  1. On Start, initializes the health prober,
//     writes initial state to LiveState, and
//     triggers an async startup probe cycle.
//  2. On SIGHUP Reload, reconfigures WAN probe
//     policies in place without blocking the
//     controller loop.
//  3. On Stop, cancels probes and waits for all
//     probe and observation workers to exit.
//
// Example:
//
//	HealthService probes WAN targets in its own
//	loop, commits verdicts to wanstate.Store, and
//	requests controller reconciliation on change.
func HealthService() *HealthRunner {
	return &HealthRunner{mod: atomic.Pointer[health.Module]{}, stop: nil}
}

// Name returns the health service identifier.
//
// Startup logs and reload error messages use this value to identify the
// standalone WAN health probing service.
//
// Example:
//
//	Calling Name on HealthRunner returns "health" for startup logs.
func (*HealthRunner) Name() string {
	return serviceNameHealth
}

// StartupProbePending reports whether an initial health probe is running.
//
// Callers inspect this state to tell whether the first WAN probe cycle
// finished after startup.
//
// Example:
//
//	Before Start initializes the module, StartupProbePending returns false.
func (s *HealthRunner) StartupProbePending() bool {
	if mod := s.mod.Load(); mod != nil {
		return mod.StartupProbePending()
	}

	return false
}

// Start initializes the health module and triggers the startup probe.
//
// Start reads health.Config from app.daemonConfig.ModuleConfigs and skips
// activation when the module is absent.
//
// Example:
//
//	On daemon startup, Start launches background probing against WANs.
func (s *HealthRunner) Start(ctx context.Context, app *App) error {
	rawCfg, found := app.daemonConfig.ModuleConfigs["health"]
	if !found {
		return nil
	}

	healthCfg, ok := rawCfg.(health.Config)
	if !ok {
		return nil
	}

	return s.startModule(ctx, app, healthCfg)
}

// ValidateReload checks reloaded health settings before ApplyReload runs.
//
// ValidateReload delegates to Module.ValidateReload when the module is
// running so restart-only changes abort the entire SIGHUP reload.
//
// Example:
//
//	Changing health observations on SIGHUP returns an error and rolls back.
func (s *HealthRunner) ValidateReload(
	ctx context.Context,
	app *App,
	update ReloadUpdate,
) error {
	rawCfg, found := update.Settings["health"]
	if !found {
		return nil
	}

	healthCfg, ok := rawCfg.(health.Config)
	if !ok {
		err := fmt.Errorf("%w: health received %T", controller.ErrReloadSettings, rawCfg)
		if app != nil && app.logger != nil {
			app.logger.ErrorContext(
				ctx,
				"health: invalid reload settings type",
				"type",
				fmt.Sprintf("%T", rawCfg),
				"err",
				err,
			)
		}

		return err
	}

	if mod := s.mod.Load(); mod != nil {
		return validateRunningHealthReload(ctx, app, mod, healthCfg)
	}

	if _, err := health.New(healthCfg); err != nil {
		if app != nil && app.logger != nil {
			app.logger.ErrorContext(ctx, "health: invalid service config", "err", err)
		}

		return fmt.Errorf("validate health service config: %w", err)
	}

	return nil
}

func validateRunningHealthReload(
	ctx context.Context,
	app *App,
	mod *health.Module,
	healthCfg health.Config,
) error {
	err := mod.ValidateReload(ctx, healthCfg)
	if err == nil {
		return nil
	}

	if app != nil && app.logger != nil {
		app.logger.ErrorContext(ctx, "health: reload validation failed", "err", err)
	}

	if errors.Is(err, health.ErrReloadSettings) {
		return fmt.Errorf("%w: %w", controller.ErrReloadSettings, err)
	}

	return fmt.Errorf("validate health reload: %w", err)
}

// ApplyReload applies validated health settings to the running service.
//
// If Start initialized the module, ApplyReload reconfigures probes in
// place; otherwise it starts the module with the new configuration.
//
// Example:
//
//	After ValidateReload passes on SIGHUP, ApplyReload updates probes.
func (s *HealthRunner) ApplyReload(ctx context.Context, app *App, update ReloadUpdate) {
	rawCfg, found := update.Settings["health"]
	if !found {
		return
	}

	healthCfg, ok := rawCfg.(health.Config)
	if !ok {
		return
	}

	if mod := s.mod.Load(); mod != nil {
		if err := mod.Reconfigure(ctx, healthCfg); err != nil {
			app.logger.WarnContext(ctx, "health: reload failed", "err", err)

			return
		}

		mod.TriggerProbeIfPending()

		return
	}

	if err := s.startModule(ctx, app, healthCfg); err != nil {
		app.logger.WarnContext(ctx, "health: start on reload failed", "err", err)
	}
}

// Stop cancels active health probes and waits for workers to exit.
//
// Stop clears the atomic module pointer before waiting so concurrent
// callers observe the shutdown state.
//
// Example:
//
//	On daemon exit, Stop drains background health probe goroutines.
func (s *HealthRunner) Stop(_ context.Context, _ *App) {
	if s.stop != nil {
		s.stop()
		s.stop = nil
	}

	if mod := s.mod.Swap(nil); mod != nil {
		mod.Wait()
	}
}

func (s *HealthRunner) startModule(
	ctx context.Context,
	app *App,
	healthCfg health.Config,
) error {
	mod, err := health.New(healthCfg)
	if err != nil {
		app.logger.WarnContext(ctx, "health: construct service failed", "err", err)

		return fmt.Errorf("construct health service: %w", err)
	}

	healthCtx, cancelHealth := context.WithCancel(ctx)

	var onTransition func(string)
	if app.ctrl != nil {
		onTransition = app.ctrl.RequestReconcile
	}

	deps := health.Dependencies{
		Connections:  app.daemonConfig.Connections,
		Log:          app.logger,
		Alerts:       app.daemonConfig.Notifier,
		LiveState:    app.daemonConfig.LiveState,
		OnTransition: onTransition,
		Prober:       probebackend.NewHealthClient(),
		LinkState:    nlbackend.NewLinkReader(),
		Clock:        nil,
		ObservationBackend: probebackend.NewObservationBackend(
			func(
				ctx context.Context,
				log *slog.Logger,
				family string,
				dest string,
				source string,
				mark uint32,
			) (observation.RouteResult, bool, error) {
				result, found, err := nlbackend.RouteLookup(ctx, log, family, dest, source, mark)
				if err != nil {
					log.WarnContext(ctx, "health: route lookup failed", "dest", dest, "err", err)

					return observation.RouteResult{}, false, fmt.Errorf(
						"route lookup %s: %w",
						dest,
						err,
					)
				}

				return observation.RouteResult{
					OIF:     result.OIF,
					Gateway: result.Gateway,
				}, found, nil
			},
		),
	}

	if err := mod.InitWithDependencies(healthCtx, deps); err != nil {
		cancelHealth()
		if errors.Is(err, health.ErrModuleDisabled) {
			return nil
		}

		app.logger.WarnContext(ctx, "health: start service failed", "err", err)

		return fmt.Errorf("start health service: %w", err)
	}

	s.mod.Store(mod)
	s.stop = cancelHealth
	mod.TriggerStartupProbe()

	return nil
}
