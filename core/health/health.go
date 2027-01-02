package health

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/observation"
	"goodkind.io/mwan/core/wanstate"
)

const (
	moduleName            = "health"
	alertKindWANUnhealthy = "wan-health"

	// startupCycleWait bounds how long the startup reconcile pass waits for the
	// first probe cycle.
	startupCycleWait = 5 * time.Second
)

type pingFunc func(
	context.Context,
	string,
	netip.Addr,
	time.Duration,
) (time.Duration, error)

type httpFunc func(context.Context, string, string, time.Duration) (int, error)

// State stays wire-compatible with the shell state file while preventing
// arbitrary strings from entering the module's hysteresis state machine.
type State string

const (
	// StateUnknown preserves the shell warmup state until a threshold is met.
	StateUnknown State = "unknown"
	// StateHealthy records that consecutive cycles met recovery.
	StateHealthy State = "healthy"
	// StateUnhealthy records that consecutive cycles met failure.
	StateUnhealthy State = "unhealthy"
)

// WAN identifies one provider uplink and defines
// probe-policy overrides and its selection tier.
type WAN struct {
	ID                 connectionid.ID
	Name               string
	Iface              string
	Tier               uint8
	TargetsV4          []netip.Addr
	TargetsV6          []netip.Addr
	HTTPURLs           []string
	RequiredInterfaces []string
	PingCount          int
	SuccessThreshold   int
	FailureThreshold   int
	RecoveryThreshold  int
	CheckInterval      time.Duration
}

// Key resolves the stable map key used to index
// per-connection health state in wanstate.Store.
//
// Callstack: health > state > [wan key]
//
// Called by:
//
//	Module.runCycle, initStatuses, publishLiveState
//
// What it does:
//  1. Returns ID when populated, otherwise Name.
//
// Example:
//
//	WAN{ID: "isp1", Name: "ISP 1"} returns "isp1".
func (wan WAN) Key() string {
	if wan.ID != "" {
		return wan.ID.String()
	}

	return wan.Name
}

// targetsV4 and targetsV6 read nil and empty differently, unlike every other
// resolver here. A nil list is a family the provider named no targets for,
// which inherits the module-wide list; an empty list is a family the provider
// declared it has none of, which stays empty so the module probes nothing in
// it. Without that distinction an IPv4-only provider would inherit the public
// resolvers applyDefaults installs and ping them out a link with no IPv6.
//
// These two lists are the only statement of whether a provider's link carries
// an address family. Three facts about a link are independent and must not be
// read off one another: whether the link has IPv6 at all, which these lists
// declare; whether the ISP delegates a prefix, which npt-prefix carries; and
// whether the link has a static IPv4 address, which v4-source carries. An ISP
// can advertise working IPv6 on the link and delegate no prefix, and such a
// provider is probed over IPv6 and routed over IPv6 while getting no
// translation and no IPv6 source rule.
func (wan WAN) targetsV4(cfg Config) []netip.Addr {
	if wan.TargetsV4 != nil {
		return wan.TargetsV4
	}

	return cfg.TargetsV4
}

func (wan WAN) targetsV6(cfg Config) []netip.Addr {
	if wan.TargetsV6 != nil {
		return wan.TargetsV6
	}

	return cfg.TargetsV6
}

func (wan WAN) httpURLs(cfg Config) []string {
	if len(wan.HTTPURLs) > 0 {
		return wan.HTTPURLs
	}

	return cfg.HTTPURLs
}

func (wan WAN) pingCount(cfg Config) int {
	if wan.PingCount != 0 {
		return wan.PingCount
	}

	return cfg.PingCount
}

func (wan WAN) successThreshold(cfg Config) int {
	if wan.SuccessThreshold != 0 {
		return wan.SuccessThreshold
	}

	return cfg.SuccessThreshold
}

func (wan WAN) failureThreshold(cfg Config) int {
	if wan.FailureThreshold != 0 {
		return wan.FailureThreshold
	}

	return cfg.FailureThreshold
}

func (wan WAN) recoveryThreshold(cfg Config) int {
	if wan.RecoveryThreshold != 0 {
		return wan.RecoveryThreshold
	}

	return cfg.RecoveryThreshold
}

func (wan WAN) checkInterval(cfg Config) time.Duration {
	if wan.CheckInterval > 0 {
		return wan.CheckInterval
	}

	return cfg.Interval
}

// Config keeps module-wide probe policy as the fallback for per-WAN overrides.
type Config struct {
	Observations      *observation.ContinuousSettings
	TargetsV4         []netip.Addr
	TargetsV6         []netip.Addr
	HTTPURLs          []string
	Timeout           time.Duration
	Interval          time.Duration
	PingCount         int
	SuccessThreshold  int
	FailureThreshold  int
	RecoveryThreshold int
	WANs              []WAN
}

// ModuleConfigName supplies the registry key that Controller.New and
// moduleconfig.Build use to match health.Config to the health module.
//
// It performs no I/O and always returns the constant "health" string so role
// configuration lookup stays deterministic.
//
// Example:
//
//	Config storage: moduleconfig.Build stores health.Config under "health"
//	Config lookup:  Controller.New retrieves it via ModuleConfigName
func (Config) ModuleConfigName() string { return moduleName }

type wanStatus struct {
	State     State
	OKCount   int
	FailCount int
}

type probeResult struct {
	Passed bool
	// V6Probed and V4Probed record whether the provider carries that family at
	// all. A provider with no targets in a family is not probed in it, and its
	// zero counts below are the absence of a probe rather than a failed one.
	V6Probed       bool
	V4Probed       bool
	V6Passed       bool
	V4Passed       bool
	V6Successes    int
	V4Successes    int
	HTTP6Successes int
	HTTP4Successes int
}

type transition struct {
	WAN  WAN
	From State
	To   State
}

// Dependencies supplies the explicit runtime inputs that HealthService passes
// to the standalone health prober. Using this struct avoids constructing a
// sparse controller.Env and keeps health decoupled from controller-internal
// hooks and DHCP clients.
type Dependencies struct {
	Connections        []interfaceintent.Connection
	Log                *slog.Logger
	Alerts             notify.Notifier
	LiveState          *wanstate.Store
	OnTransition       func(reason string)
	Prober             ProbeClient
	LinkState          LinkStateReader
	Clock              clock.Clock
	ObservationBackend observation.Backend
}

// Module serializes probe cycles so the interval loop and reconcile-triggered
// cycle cannot advance hysteresis from overlapping observations.
type Module struct {
	mu  sync.Mutex
	Log *slog.Logger

	deps               Dependencies
	cfg                Config
	configured         bool
	loopReset          chan struct{}
	probeNow           chan struct{}
	observationWorkers sync.WaitGroup

	cycleMu               sync.Mutex
	cycleCancel           context.CancelFunc
	pendingReload         *pendingHealthReload
	probeOnPendingReload  bool
	reconcileMu           sync.Mutex
	reconcilePending      bool
	reconcileCycleRunning bool
	statuses              map[string]wanStatus
	familyStates          map[string]familyStatuses
	lastProbeAt           map[string]time.Time
	lastFamilyProbeAt     map[string]familyProbeTimes
	// lastTransition records when each WAN's verdict last changed, for
	// the management surface. Guarded by cycleMu: only runCycle writes it.
	lastTransition map[string]time.Time
	// cycleMu guards families and lastResults: only runCycle writes them.
	families    map[string]familyStatuses
	lastResults map[string]probeResult

	clk                 clock.Clock
	probeV4             pingFunc
	probeV6             pingFunc
	probeHTTP6          httpFunc
	probeHTTP4          httpFunc
	checkInterfaceReady interfaceReadinessFunc
}

// Lock acquires the module state mutex for coordinated state access.
//
// Concurrent probe and reload goroutines acquire this mutex before reading
// or updating WAN health state. Pair every Lock call with a matching Unlock.
//
// Example:
//
//	A reload pass acquires Lock, replaces the active probe targets, and
//	calls Unlock after storing the updated map.
func (m *Module) Lock() { m.mu.Lock() }

// Unlock releases the module state mutex acquired by Lock.
//
// Call Unlock only after the matching Lock call completes.
//
// Example:
//
//	After reading a link readiness snapshot, the caller releases the mutex
//	for the next probe sample update.
func (m *Module) Unlock() { m.mu.Unlock() }

// InitWithDependencies validates WAN probe settings, seeds the state file, and
// starts the background probe loop using explicit standalone dependencies.
//
// Callstack: start > runtime > [health] > probes
//
// Called by:
//
//	HealthService.start -> startHealthModule (health_service.go)
//	Module.Init (health.go)
//
// Calls:
//   - validateConfig (config.go)
//   - initObservations (health.go)
//   - setDefaultProbes (readiness.go)
//   - initStatuses (state.go)
//   - probeLoop (health.go, in goroutine)
//
// What it does:
//  1. Stores deps and prepares the module logger.
//  2. Returns ErrModuleDisabled when WANs and recurring observations are not
//     configured.
//  3. Validates probe config, starts recurring observations, seeds LiveState,
//     and launches the background probe loop.
//
// Example:
//
//	Input:  HealthService passes Dependencies with LiveState and OnTransition
//	Output: LiveState is seeded and probeLoop starts without controller.Env
func (m *Module) InitWithDependencies(ctx context.Context, deps Dependencies) error {
	m.deps = deps
	baseLog := deps.Log
	if baseLog == nil {
		baseLog = slog.Default()
	}

	log := baseLog.With("module", moduleName)
	m.Log = log
	cfg := m.configSnapshot()
	log.InfoContext(
		ctx,
		"health: Init",
		"wan_count",
		len(cfg.WANs),
		"interval",
		cfg.Interval.String(),
	)
	if !m.configured && len(cfg.WANs) == 0 && cfg.Observations == nil {
		log.WarnContext(ctx, "health: no WAN config; disabling module")

		return fmt.Errorf("%w: health: no [daemon.wan] WANs", ErrModuleDisabled)
	}

	if err := validateConfig(cfg); err != nil {
		log.WarnContext(ctx, "health: invalid config", "err", err)

		return fmt.Errorf("health: invalid config: %w", err)
	}

	if m.loopReset == nil {
		m.loopReset = make(chan struct{}, 1)
	}

	if m.probeNow == nil {
		m.probeNow = make(chan struct{}, 1)
	}

	if err := m.initObservations(ctx, deps, log, cfg); err != nil {
		return err
	}

	if deps.Clock != nil {
		m.clk = deps.Clock
	} else if m.clk == nil {
		m.clk = clock.NewReal()
	}

	if deps.Prober != nil {
		m.probeV4 = deps.Prober.Ping4
		m.probeV6 = deps.Prober.Ping6
		m.probeHTTP4 = deps.Prober.HTTPCheck4
		m.probeHTTP6 = deps.Prober.HTTPCheck6
	}

	if len(cfg.WANs) > 0 {
		m.initStatuses(cfg)
	}

	// The per-cycle recover in runCycleGuarded keeps a panicking cycle from
	// killing the loop; this outer recover is a required last-resort backstop for
	// a panic in the loop's own control code (it should effectively never fire).
	m.observationWorkers.Go(func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(ctx, "health: probe loop panicked", "err", fmt.Sprint(recovered))
			}
		}()
		m.probeLoop(ctx, log)
	})

	return nil
}

// Wait blocks until the probe loop and
// observation workers exit on shutdown.
//
// Callstack: stop > controller > [health wait]
//
// Called by:
//
//	Controller.Run -> shutdownModules (loop.go)
//
// Calls:
//   - observationWorkers.Wait (in sync)
//
// What it does:
//  1. Waits for every background probe and
//     observation goroutine to finish.
//
// Example:
//
//	After SIGTERM cancels ctx, Wait returns once
//	the probe loop and observation workers exit.
func (m *Module) Wait() {
	m.observationWorkers.Wait()
}

// Reconcile triggers a startup probe cycle when
// any WAN status is still unknown.
//
// Callstack: loop > reconcile > [health] > probes
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//
// Calls:
//   - needsUnknownProbe (health.go)
//   - runStartupProbeCycle (pending.go)
//
// What it does:
//  1. Returns early when WANs are empty or a
//     reconcile probe is already running.
//  2. Checks whether any WAN needs an unknown
//     warmup probe.
//  3. Starts one probe cycle and waits at most
//     startupCycleWait before returning.
//
// Example:
//
//	On the first reconcile pass with two unknown
//	WANs, Reconcile probes for up to 5 seconds.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	if len(m.configSnapshot().WANs) == 0 {
		return nil
	}

	if err := ctx.Err(); err != nil {
		log.WarnContext(ctx, "health: reconcile canceled", "err", err)

		return fmt.Errorf("health: reconcile canceled: %w", err)
	}

	m.reconcileMu.Lock()
	if m.reconcileCycleRunning {
		m.reconcileMu.Unlock()

		return nil
	}

	pending := m.reconcilePending
	m.reconcileMu.Unlock()

	if !pending && !m.needsUnknownProbe(ctx, log) {
		return nil
	}

	m.reconcileMu.Lock()
	if m.reconcileCycleRunning {
		m.reconcileMu.Unlock()

		return nil
	}

	m.reconcilePending = false
	m.reconcileCycleRunning = true
	m.reconcileMu.Unlock()

	return m.runStartupProbeCycle(ctx, log)
}

// EvaluateAlerts satisfies controller.Module
// because health alerts emit inside probes.
//
// Callstack: loop > alerts > [health]
//
// Called by:
//
//	Controller.runLoop -> evaluateAlertsAll
//	(loop.go)
//
// Calls:
//   - none (alerts emit in emitTransition)
//
// What it does:
//  1. Returns without work because transitions
//     emit alerts right when probe cycles finish.
//
// Example:
//
//	A periodic tick calls EvaluateAlerts, which
//	returns since emitTransition already alerted.
func (m *Module) EvaluateAlerts(_ context.Context, _ *slog.Logger, _ time.Time) {}

// TriggerStartupProbe schedules an immediate initial probe cycle on the
// background probe loop without blocking the caller.
//
// StartupProbePending reports true until that initial probe cycle completes,
// and completion requests a controller reconciliation pass so routing and
// forwarding status evaluate the newly committed verdicts.
//
// Example:
//
//	Input:  HealthService starts with two configured WANs
//	Output: probeLoop runs the initial probe cycle immediately in the background
func (m *Module) TriggerStartupProbe() {
	if len(m.configSnapshot().WANs) == 0 {
		return
	}

	m.reconcileMu.Lock()
	m.reconcileCycleRunning = true
	m.reconcileMu.Unlock()

	if m.probeNow == nil {
		return
	}

	select {
	case m.probeNow <- struct{}{}:
	default:
	}
}

// TriggerProbeIfPending schedules an immediate background probe cycle when a
// reload reset or added WANs that need probing.
//
// Example:
//
//	Input:  SIGHUP reload adds isp-c and sets reconcilePending
//	Output: probeLoop runs a cycle immediately without blocking reload
func (m *Module) TriggerProbeIfPending() {
	m.Lock()
	if m.pendingReload != nil {
		m.probeOnPendingReload = true
		m.Unlock()

		return
	}

	m.Unlock()

	m.reconcileMu.Lock()
	pending := m.reconcilePending
	m.reconcilePending = false
	m.reconcileMu.Unlock()

	if !pending || m.probeNow == nil {
		return
	}

	select {
	case m.probeNow <- struct{}{}:
	default:
	}
}

var errObservationsRequireLiveStateAndAlerts = errors.New(
	"recurring observations require live state and alerts",
)

func (m *Module) configSnapshot() Config {
	m.Lock()
	defer m.Unlock()

	return m.cfg
}

func (m *Module) liveState() *wanstate.Store {
	return m.deps.LiveState
}

func (m *Module) notifyTransition(reason string) {
	if m.deps.OnTransition != nil {
		m.deps.OnTransition(reason)
	}
}

func (m *Module) initObservations(
	ctx context.Context,
	deps Dependencies,
	log *slog.Logger,
	cfg Config,
) error {
	if cfg.Observations == nil {
		return nil
	}

	if deps.LiveState == nil || deps.Alerts == nil {
		return errObservationsRequireLiveStateAndAlerts
	}

	settings := *cfg.Observations
	settings.Runtime.State = deps.LiveState
	if settings.Runtime.Backend == nil {
		settings.Runtime.Backend = deps.ObservationBackend
	}

	for _, scheduled := range settings.Checks {
		if err := deps.LiveState.ConfigureCheck(
			scheduled.Check,
			scheduled.IntervalSeconds,
		); err != nil {
			log.ErrorContext(
				ctx,
				"health observation state could not be initialized",
				"check_id",
				scheduled.Check.ID,
				"err",
				err,
			)

			return fmt.Errorf("configure health observation: %w", err)
		}
	}

	m.observationWorkers.Go(func() {
		summary, err := observation.RunContinuous(
			ctx,
			settings,
			deps.Alerts,
			log,
			deps.LiveState.RecordCheck,
		)
		if err != nil {
			log.ErrorContext(ctx, "recurring health observations failed", "err", err)
		}

		log.Info("recurring health observations stopped", "summary", summary)
	})

	return nil
}

func (m *Module) completeStartupProbe() {
	m.reconcileMu.Lock()
	wasRunning := m.reconcileCycleRunning
	m.reconcileCycleRunning = false
	m.reconcileMu.Unlock()

	if wasRunning {
		m.notifyTransition("health startup probe cycle completed")
	}
}

// probeLoop runs periodic probe cycles with a
// full interval between cycles until ctx ends.
//
// Callstack: health > [probe loop] > cycle
//
// Called by:
//
//	Module.Init (health.go, in goroutine)
//
// Calls:
//   - configSnapshot (health.go)
//   - runCycleGuarded (health.go)
//
// What it does:
//  1. Arms a timer for cfg.Interval whenever
//     WANs are configured.
//  2. Re-arms the timer on config reload signals
//     through loopReset.
//  3. Runs one guarded probe cycle on each tick
//     until ctx is canceled.
func (m *Module) probeLoop(ctx context.Context, log *slog.Logger) {
	// Use a timer reset after each cycle rather than a ticker so the full
	// interval always elapses between the end of one cycle and the start of the
	// next. A ticker queues a tick during a long cycle and fires it immediately,
	// collapsing the shell's post-cycle delay and probing back to back.
	var timer *time.Timer
	var timerC <-chan time.Time
	arm := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
			timerC = nil
		}

		cfg := m.configSnapshot()
		if len(cfg.WANs) == 0 {
			return
		}

		timer = time.NewTimer(cfg.Interval)
		timerC = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	arm()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.probeNow:
			m.applyPendingReload(ctx)
			m.runCycleGuarded(ctx, log)
			m.completeStartupProbe()
			arm()
		case <-m.loopReset:
			m.applyPendingReload(ctx)
			arm()
		case <-timerC:
			m.applyPendingReload(ctx)
			m.runCycleGuarded(ctx, log)
			arm()
		}
	}
}

// runCycleGuarded runs one probe cycle and recovers from a panic so a single
// bad cycle (for example inside a netif primitive) logs and the interval loop
// keeps publishing state, instead of the goroutine dying for the rest of the
// process lifetime. health is the sole source of WAN state for later WAN-role
// modules, so a permanently dead loop is a quiet, serious degradation.
func (m *Module) runCycleGuarded(ctx context.Context, log *slog.Logger) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.ErrorContext(ctx, "health: probe cycle panicked", "err", fmt.Sprint(recovered))
		}
	}()
	if err := m.runCycle(ctx, log); err != nil {
		log.WarnContext(ctx, "health: interval probe cycle failed", "err", err)
	}
}

// runCycle probes every ready WAN, advances
// hysteresis, and commits the updated verdicts.
//
// Callstack: health > probe loop > [cycle] > state
//
// Called by:
//
//	Module.runCycleGuarded (health.go)
//	Module.runStartupProbeCycle (pending.go)
//
// Calls:
//   - planWANReadiness (readiness.go)
//   - probeWANFamilies (health.go)
//   - advanceHealth (health.go)
//   - advanceFamilies (family.go)
//   - commitCycleResults (health.go)
//
// What it does:
//  1. Serializes cycles under cycleMu and plans
//     ready IPv4 and IPv6 legs per WAN.
//  2. Probes active families and advances WAN
//     and per-family hysteresis counters.
//  3. Writes the state file, updates LiveState,
//     and emits transition alerts.
func (m *Module) runCycle(ctx context.Context, log *slog.Logger) error {
	if err := ctx.Err(); err != nil {
		log.WarnContext(ctx, "health: reconcile canceled", "err", err)

		return fmt.Errorf("health: reconcile canceled: %w", err)
	}

	m.cycleMu.Lock()
	defer m.cycleMu.Unlock()

	m.applyPendingReloadLocked(ctx)

	cycleCtx, cycleCancel := context.WithCancel(ctx)
	m.Lock()
	m.cycleCancel = cycleCancel
	m.Unlock()

	defer func() {
		m.Lock()
		m.cycleCancel = nil
		m.Unlock()
		cycleCancel()
		m.applyPendingReloadLocked(ctx)
	}()

	cfg := m.configSnapshot()
	if len(cfg.WANs) == 0 {
		return nil
	}

	nextStatuses := m.snapshotStatuses()
	transitions := make([]transition, 0, len(cfg.WANs))
	results := make(map[string]probeResult, len(cfg.WANs))
	familyChanged := false
	failedProbeCycles := 0

	for _, wan := range cfg.WANs {
		if stopped, err := checkCycleCanceled(ctx, cycleCtx, log); stopped {
			return err
		}

		current := nextStatuses[wan.Key()]
		plan := m.planWANReadiness(cycleCtx, cfg, wan, current, m.families[wan.Key()], log)
		if !plan.v6Active && !plan.v4Active {
			continue
		}

		m.recordLastProbe(wan.Key(), m.now(), plan.v6Active, plan.v4Active)
		result := m.probeWANFamilies(cycleCtx, cfg, wan, plan, log)
		if stopped, err := checkCycleCanceled(ctx, cycleCtx, log); stopped {
			return err
		}

		m.recordLastProbe(wan.Key(), m.now(), plan.v6Active, plan.v4Active)

		results[wan.Key()] = result
		if !result.Passed {
			failedProbeCycles++
		}

		next, changed := advanceHealth(
			current,
			result.Passed,
			wan.failureThreshold(cfg),
			wan.recoveryThreshold(cfg),
		)
		nextStatuses[wan.Key()] = next
		familyChanged = m.advanceFamilies(cfg, wan, result) || familyChanged
		if changed {
			transitions = m.appendTransition(transitions, wan, current.State, next.State)
		}

		logProbeResult(ctx, log, wan, result, next)
	}

	m.commitCycleResults(
		ctx,
		log,
		cfg,
		nextStatuses,
		results,
		transitions,
		failedProbeCycles,
		familyChanged,
	)

	return nil
}

func checkCycleCanceled(
	ctx context.Context,
	cycleCtx context.Context,
	log *slog.Logger,
) (bool, error) {
	if cycleCtx.Err() == nil {
		return false, nil
	}

	if ctx.Err() == nil {
		log.DebugContext(ctx, "health: probe cycle preempted by reload")

		return true, nil
	}

	log.WarnContext(ctx, "health: probe cycle canceled", "err", ctx.Err())

	return true, fmt.Errorf("health: probe cycle canceled: %w", ctx.Err())
}

func (m *Module) appendTransition(
	transitions []transition,
	wan WAN,
	fromState State,
	toState State,
) []transition {
	transitions = append(
		transitions,
		transition{
			WAN:  wan,
			From: fromState,
			To:   toState,
		},
	)
	if m.lastTransition == nil {
		m.lastTransition = map[string]time.Time{}
	}

	m.lastTransition[wan.Key()] = m.now()

	return transitions
}

// commitCycleResults updates LiveState and emits transitions.
//
// Callstack: health > cycle > [commit] > loop
//
// Called by:
//
//	Module.runCycle (health.go)
//
// Calls:
//   - publishLiveState (health.go)
//   - LiveState.RecordFailedProbeCycle (in wanstate)
//   - emitTransitions (health.go)
//   - Env.RequestReconcile (loop.go)
//
// What it does:
//  1. Stores verdicts in memory and publishes
//     them plus failed cycle counts to LiveState.
//  2. Emits WAN transitions and asks the loop to
//     reconcile if a family verdict changed.
func (m *Module) commitCycleResults(
	ctx context.Context,
	log *slog.Logger,
	cfg Config,
	nextStatuses map[string]wanStatus,
	results map[string]probeResult,
	transitions []transition,
	failedProbeCycles int,
	familyChanged bool,
) {
	if m.lastResults == nil {
		m.lastResults = make(map[string]probeResult, len(results))
	}

	maps.Copy(m.lastResults, results)

	m.Lock()
	m.statuses = nextStatuses
	m.familyStates = maps.Clone(m.families)
	m.Unlock()
	m.publishLiveState(cfg, nextStatuses, m.lastResults)
	if store := m.liveState(); store != nil {
		for range failedProbeCycles {
			store.RecordFailedProbeCycle()
		}
	}

	m.emitTransitions(ctx, log, transitions)
	if familyChanged {
		m.notifyTransition("health address family verdict changed")
	}
}

// publishLiveState updates the local snapshot when this process serves the
// management API. It preserves each stored verdict and marks unprobed families
// with ProbeNone.
func (m *Module) publishLiveState(
	cfg Config,
	statuses map[string]wanStatus,
	results map[string]probeResult,
) {
	store := m.liveState()
	if store == nil {
		return
	}

	members := make(map[string]wanstate.MemberHealth, len(cfg.WANs))
	for _, wan := range cfg.WANs {
		status := statuses[wan.Key()]
		hasHTTP := len(wan.httpURLs(cfg)) > 0
		member := wanstate.MemberHealth{
			Verdict:             verdictOf(status.State),
			ConsecutiveFailures: 0,
			LastTransition:      m.lastTransition[wan.Key()],
			V4:                  wanstate.ProbeNone,
			V6:                  wanstate.ProbeNone,
			V4Verdict:           verdictOf(m.families[wan.Key()].v4.State),
			V6Verdict:           verdictOf(m.families[wan.Key()].v6.State),
			V4Configured:        len(wan.targetsV4(cfg)) > 0 || hasHTTP,
			V6Configured:        len(wan.targetsV6(cfg)) > 0 || hasHTTP,
		}
		if status.FailCount > 0 && status.FailCount <= math.MaxUint32 {
			member.ConsecutiveFailures = uint32(status.FailCount)
		}

		if result, ran := results[wan.Key()]; ran {
			threshold := wan.successThreshold(cfg)
			if result.V6Probed {
				member.V6 = legResult(result.V6Successes, result.HTTP6Successes, threshold)
			}

			if result.V4Probed {
				member.V4 = legResult(result.V4Successes, result.HTTP4Successes, threshold)
			}
		}

		members[wan.Key()] = member
	}

	store.SetHealth(members)
}

// verdictOf maps the module's hysteresis state onto the management
// surface's verdict values.
func verdictOf(state State) wanstate.Health {
	switch state {
	case StateHealthy:
		return wanstate.HealthHealthy
	case StateUnhealthy:
		return wanstate.HealthUnhealthy
	case StateUnknown:
		return wanstate.HealthUnknown
	}

	return wanstate.HealthUnknown
}

// legResult reduces one family's probe counts to its served outcome.
func legResult(pingSuccesses int, httpSuccesses int, threshold int) wanstate.ProbeResult {
	if pingSuccesses >= threshold || httpSuccesses >= 1 {
		return wanstate.ProbePass
	}

	return wanstate.ProbeFail
}

// probeWANFamilies runs ping and HTTP probes for
// every active address family on one WAN.
//
// Callstack: health > cycle > [probe WAN] > netif
//
// Called by:
//
//	Module.runCycle (health.go)
//
// Calls:
//   - probeTargets (health.go)
//   - probeHTTPURLs (health.go)
//
// What it does:
//  1. Runs ping and HTTP checks for each ready
//     IPv6 and IPv4 leg on the WAN.
//  2. Marks a leg passed when ping successes hit
//     the threshold or one HTTP check succeeds.
//  3. Marks the WAN passed if either active leg
//     passed.
func (m *Module) probeWANFamilies(
	ctx context.Context,
	cfg Config,
	wan WAN,
	plan familyReadinessPlan,
	log *slog.Logger,
) probeResult {
	// A family the provider lists no ping targets for is a family it does not
	// carry, so neither leg of it runs: no echo request and no HTTP request
	// forced onto it. A provider on an IPv4-only link would otherwise spend
	// every cycle failing IPv6 probes it can never answer. The target lists are
	// the only input to this decision. Whether the ISP delegates a prefix is a
	// separate fact and never decides whether a family is probed: a provider
	// given IPv6 by router advertisement with no DHCPv6-PD delegation carries
	// IPv6 targets and is probed over IPv6 like any other.
	v6Targets := wan.targetsV6(cfg)
	v4Targets := wan.targetsV4(cfg)
	result := probeResult{
		Passed:         false,
		V6Probed:       plan.v6Active,
		V4Probed:       plan.v4Active,
		V6Passed:       false,
		V4Passed:       false,
		V6Successes:    0,
		V4Successes:    0,
		HTTP6Successes: 0,
		HTTP4Successes: 0,
	}
	if plan.v6Ready {
		result.V6Successes = m.probeTargets(ctx, cfg, wan, v6Targets, m.probeV6)
		result.HTTP6Successes = m.probeHTTPURLs(ctx, cfg, wan, "inet6", m.probeHTTP6, log)
	}

	if plan.v4Ready {
		result.V4Successes = m.probeTargets(ctx, cfg, wan, v4Targets, m.probeV4)
		result.HTTP4Successes = m.probeHTTPURLs(ctx, cfg, wan, "inet", m.probeHTTP4, log)
	}

	// Verdict matches health-check.sh check_wan_health: each address family the
	// provider carries forms its own leg (ping threshold OR at least one HTTP
	// success in that family), and the WAN is healthy when the IPv6 leg
	// (preferred, the P0 signal) or the IPv4 leg (fallback) passes. Every family
	// the provider carries is probed every cycle regardless of outcome (v6
	// primary, v4 always), so a v4 flap never fails a healthy-v6 WAN and a v6
	// outage can still fall back to v4. An IPv4-only HTTP success never vouches
	// for IPv6 and the reverse, and a family the provider does not carry votes
	// neither way.
	successThreshold := wan.successThreshold(cfg)
	v6Passed := plan.v6Active &&
		(result.V6Successes >= successThreshold || result.HTTP6Successes >= 1)
	v4Passed := plan.v4Active &&
		(result.V4Successes >= successThreshold || result.HTTP4Successes >= 1)
	result.V6Passed, result.V4Passed = v6Passed, v4Passed
	result.Passed = v6Passed || v4Passed

	return result
}

// probeHTTPURLs runs every configured HTTP URL through one family-forced
// probe and counts successes for that family's verdict leg.
func (m *Module) probeHTTPURLs(
	ctx context.Context,
	cfg Config,
	wan WAN,
	family string,
	probe httpFunc,
	log *slog.Logger,
) int {
	if probe == nil {
		return 0
	}

	successes := 0

	for _, url := range wan.httpURLs(cfg) {
		if ctx.Err() != nil {
			break
		}

		statusCode, err := probe(ctx, wan.Iface, url, cfg.Timeout)
		reachable := err == nil
		if reachable {
			successes++
		}

		log.DebugContext(
			ctx,
			"health: HTTP probe result",
			"wan",
			wan.Key(),
			"iface",
			wan.Iface,
			"family",
			family,
			"url",
			url,
			"status_code",
			statusCode,
			"reachable",
			reachable,
			"err",
			err,
		)
	}

	return successes
}

func (m *Module) probeTargets(
	ctx context.Context,
	cfg Config,
	wan WAN,
	targets []netip.Addr,
	probe pingFunc,
) int {
	if probe == nil {
		return 0
	}

	successes := 0

	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}

		targetReached := false

		for range wan.pingCount(cfg) {
			if ctx.Err() != nil {
				break
			}

			if _, err := probe(ctx, wan.Iface, target, cfg.Timeout); err == nil {
				targetReached = true
			}
		}

		if targetReached {
			successes++
		}
	}

	return successes
}

func (m *Module) now() time.Time {
	if m.clk != nil {
		return m.clk.Now()
	}

	return time.Now()
}

func logProbeResult(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
	result probeResult,
	next wanStatus,
) {
	log.DebugContext(
		ctx,
		"health: probe result",
		"wan",
		wan.Key(),
		"iface",
		wan.Iface,
		"passed",
		result.Passed,
		"v6_successes",
		result.V6Successes,
		"v4_successes",
		result.V4Successes,
		"http6_successes",
		result.HTTP6Successes,
		"http4_successes",
		result.HTTP4Successes,
		"state",
		next.State,
		"ok_count",
		next.OKCount,
		"fail_count",
		next.FailCount,
	)
}

func (m *Module) recordLastProbe(
	key string,
	timestamp time.Time,
	v6Active bool,
	v4Active bool,
) {
	m.Lock()
	if m.lastProbeAt == nil {
		m.lastProbeAt = make(map[string]time.Time, len(m.cfg.WANs))
	}

	if m.lastFamilyProbeAt == nil {
		m.lastFamilyProbeAt = make(map[string]familyProbeTimes, len(m.cfg.WANs))
	}

	m.lastProbeAt[key] = timestamp
	familyTimes := m.lastFamilyProbeAt[key]
	if v6Active {
		familyTimes.v6 = timestamp
	}

	if v4Active {
		familyTimes.v4 = timestamp
	}

	m.lastFamilyProbeAt[key] = familyTimes
	m.Unlock()
}

func (m *Module) needsUnknownProbe(ctx context.Context, log *slog.Logger) bool {
	m.Lock()
	cfg := m.cfg
	statuses := maps.Clone(m.statuses)
	familyStates := maps.Clone(m.familyStates)
	lastProbes := maps.Clone(m.lastProbeAt)
	lastFamilyProbes := maps.Clone(m.lastFamilyProbeAt)
	m.Unlock()

	now := m.now()

	for _, wan := range cfg.WANs {
		status, present := statuses[wan.Key()]
		if m.wanNeedsUnknownProbe(
			ctx,
			cfg,
			wan,
			status,
			present,
			familyStates[wan.Key()],
			lastProbes[wan.Key()],
			lastFamilyProbes[wan.Key()],
			now,
			log,
		) {
			return true
		}
	}

	return false
}

func (m *Module) snapshotStatuses() map[string]wanStatus {
	m.Lock()
	defer m.Unlock()

	statuses := make(map[string]wanStatus, len(m.statuses))
	maps.Copy(statuses, m.statuses)

	return statuses
}

func advanceHealth(
	current wanStatus,
	cyclePassed bool,
	failureThreshold int,
	recoveryThreshold int,
) (wanStatus, bool) {
	next := current
	if cyclePassed {
		next.OKCount++
		next.FailCount = 0
		if current.State == StateUnknown || next.OKCount >= recoveryThreshold {
			next.State = StateHealthy
		}
	} else {
		next.FailCount++
		next.OKCount = 0
		if next.FailCount >= failureThreshold {
			next.State = StateUnhealthy
		}
	}

	return next, next.State != current.State
}

func (m *Module) emitTransitions(
	ctx context.Context,
	log *slog.Logger,
	transitions []transition,
) {
	for _, event := range transitions {
		m.emitTransition(ctx, log, event)
	}
}

// emitTransition streams one WAN verdict change,
// requests reconcile, and updates alerts.
//
// Callstack: health > commit > [transition] > alerts
//
// Called by:
//
//	Module.commitCycleResults -> emitTransitions
//	(health.go)
//
// Calls:
//   - LiveState.NotifyHealthTransition (in wanstate)
//   - Env.RequestReconcile (loop.go)
//   - Alerts.Notify / Alerts.Resolve (in notify)
//
// What it does:
//  1. Streams the committed transition to
//     LiveState before requesting reconciliation.
//  2. Requests an immediate reconcile pass.
//  3. Sends a warning when unhealthy or resolves
//     an active warning on recovery.
func (m *Module) emitTransition(
	ctx context.Context,
	log *slog.Logger,
	event transition,
) {
	log.InfoContext(
		ctx,
		"health: WAN state transition",
		"wan",
		event.WAN.Name,
		"iface",
		event.WAN.Iface,
		"from",
		event.From,
		"to",
		event.To,
	)
	// The management surface streams the committed transition, so a
	// subscriber learns of it at the moment it happens rather than on the
	// next poll. Hysteresis already ran; this is never a raw probe result.
	// It enqueues before the reconcile request so the tier change the
	// reconcile may cause cannot reach the stream ahead of the health
	// transition that caused it.
	if store := m.liveState(); store != nil {
		store.NotifyHealthTransition(event.WAN.Key(), verdictOf(event.From), verdictOf(event.To))
	}

	// A health transition changes routing eligibility, so ask the daemon to
	// reconcile now rather than wait for the periodic tick.
	reason := "health " + event.WAN.Name + " " + string(event.From) + "->" + string(event.To)
	m.notifyTransition(reason)

	alerts := m.deps.Alerts
	if alerts == nil {
		return
	}

	now := m.now()
	if event.To == StateUnhealthy {
		// Alert even from the unknown warmup state: a WAN that is broken from
		// startup must raise its first unhealthy alert, not stay silent until it
		// has been healthy once.
		alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    alertKindWANUnhealthy,
				Key:     event.WAN.Key(),
				Message: "health: WAN became unhealthy",
				Fields:  []slog.Attr{slog.String("iface", event.WAN.Iface)},
			},
		)

		return
	}

	if event.To == StateHealthy {
		// Skip resolving on initial warmup when an unhealthy alert is not active.
		if event.From == StateUnknown &&
			!alerts.Active(alertKindWANUnhealthy, event.WAN.Key()) {
			return
		}

		alerts.Resolve(
			ctx,
			alertKindWANUnhealthy,
			event.WAN.Key(),
			"health: WAN recovered",
			slog.String("iface", event.WAN.Iface),
		)
	}
}
