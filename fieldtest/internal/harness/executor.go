package harness

// Runner implements Executor for real-gateway runs, fault-injection prove
// runs, and load-host state restoration using host, gateway, stream, and
// loadgen primitives.
//
// Example:
//
//	Runner.Run verifies gateway capabilities, runs the 4-part preflight,
//	executes each test across its MTUs, and restores load-host changes in
//	LIFO order on exit, error, panic, or interrupt.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/mwan/fieldtest/internal/fault"
	"goodkind.io/mwan/fieldtest/internal/gateway"
	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/loadgen"
	"goodkind.io/mwan/fieldtest/internal/result"
	"goodkind.io/mwan/fieldtest/internal/version"
)

const (
	preflightTimeout  = 30 * time.Second
	healthPollCadence = 250 * time.Millisecond
)

// Runner executes fieldtest suites against a real
// gateway and load host with injectable hooks for
// deterministic unit tests.
type Runner struct {
	DetectCapabilities    func(ctx context.Context, cfg lab.Config) ([]lab.Capability, error)
	BuildPreflight        func(ctx context.Context, cfg lab.Config) (PreflightProbes, func(), error)
	SetMTU                func(nsName string, iface string, mtu int) (int, error)
	ClearFaultTable       func(nsName string) error
	FaultTarget           func(cfg lab.Config) fault.Target
	ListenPacket          loadgen.ListenFunc
	WatchRoutes           func(ctx context.Context, nsName string) (*host.RouteWatcher, error)
	ReadPortStats         func(nsName string, iface string) (host.PortStats, error)
	VerifyManagementRoute func(addrOrHost string, wantIface string) error
	WaitSoak              func(ctx context.Context) error
	WaitGatewayHealthy    func(ctx context.Context, cfg lab.Config, timeout time.Duration) error
	DefaultTrafficRatePPS int
}

// NewExecutor constructs a Runner wired to real Linux
// host primitives and gateway gRPC checks.
//
// Callstack: start > [harness]
//
// Called by:
//
//	main (cmd/mwan-fieldtest/main.go)
//
// What it does:
//  1. Wires default capability detection, preflight
//     probes, MTU management, fault cleanup, and soak
//     and gateway health helpers.
//
// Example:
//
//	main passes harness.NewExecutor() to cli.RunProcess.
func NewExecutor() *Runner {
	return &Runner{
		DetectCapabilities:    defaultDetectCapabilities,
		BuildPreflight:        defaultBuildPreflight,
		SetMTU:                host.SetLinkMTU,
		ClearFaultTable:       host.ClearFaultTable,
		FaultTarget:           defaultFaultTarget,
		ListenPacket:          host.ListenPacket,
		WatchRoutes:           host.WatchRoutes,
		ReadPortStats:         host.ReadPortStats,
		VerifyManagementRoute: host.VerifyManagementRoute,
		WaitSoak:              defaultWaitSoak,
		WaitGatewayHealthy:    defaultWaitGatewayHealthy,
		DefaultTrafficRatePPS: defaultSingleISPRatePPS,
	}
}

// Run executes every selected test across its MTU
// matrix after capability gating and preflight checks.
//
// Callstack: cli > [harness]
//
// What it does:
//  1. Verifies the real gateway supports every
//     capability declared in lab.json.
//  2. For each test and MTU, checks applicability,
//     runs the 4-part preflight, executes Test.Run,
//     and undoes all recorded load-host mutations.
//
// Example result when capability is absent:
//
//	Run{State: "not_applicable", Verdict: "not_applicable"}
func (exec *Runner) Run(
	ctx context.Context,
	tests []Test,
	cfg lab.Config,
	opts RunOptions,
) ([]result.Run, error) {
	if exec.DetectCapabilities != nil {
		observed, err := exec.DetectCapabilities(ctx, cfg)
		if err != nil {
			slog.Error("detect real gateway capabilities failed", "err", err)

			return nil, fmt.Errorf("detect gateway capabilities: %w", err)
		}

		if err := VerifyGatewayCapabilities(cfg.Gateway.Capabilities, observed); err != nil {
			return nil, err
		}
	}

	var runs []result.Run

	for _, test := range tests {
		mtus := resolveMTUs(test, opts)
		for _, mtu := range mtus {
			runs = append(runs, exec.runOne(ctx, test, cfg, opts, mtu, nil))
		}
	}

	return runs, nil
}

// Prove injects each fault listed in test.Catches and
// verifies that the paired check fails.
//
// Callstack: cli > [harness]
//
// What it does:
//  1. Iterates over every fault in test.Catches.
//  2. Runs test with each fault applied and verifies
//     its paired check reports VerdictFail.
//  3. Restores all load-host changes after each fault.
//
// Example report when every fault is caught:
//
//	ProveReport{Group: "changes", ID: "clean-restart", Passed: true}
func (exec *Runner) Prove(
	ctx context.Context,
	test Test,
	cfg lab.Config,
	opts RunOptions,
) (result.ProveReport, error) {
	report := result.ProveReport{
		Group:  test.Group,
		ID:     test.ID,
		Passed: len(test.Catches) > 0,
		Runs:   make([]result.Run, 0, len(test.Catches)),
	}

	mtu := firstMTU(test, opts)
	for _, item := range test.Catches {
		run := exec.runOne(ctx, test, cfg, opts, mtu, item)
		report.Runs = append(report.Runs, run)

		if !pairedCheckFailed(run, item.PairedCheck()) {
			report.Passed = false
		}
	}

	return report, nil
}

// Restore removes temporary fault tables from the load
// host namespaces declared in cfg.
//
// Callstack: cli > [harness] > host
//
// What it does:
//  1. Clears "inet fieldtest_fault" in both probe and
//     isp namespaces.
//
// Example namespaces cleaned:
//
//	["probe", "isp"]
func (exec *Runner) Restore(_ context.Context, cfg lab.Config) error {
	clearFn := exec.ClearFaultTable
	if clearFn == nil {
		clearFn = host.ClearFaultTable
	}

	var joined error

	for _, nsName := range []string{cfg.LoadHost.Probe.Namespace, cfg.LoadHost.ISP.Namespace} {
		if err := clearFn(nsName); err != nil {
			joined = errors.Join(joined, fmt.Errorf("clear fault table in %s: %w", nsName, err))
		}
	}

	return joined
}

func (exec *Runner) runOne(
	ctx context.Context,
	test Test,
	cfg lab.Config,
	opts RunOptions,
	mtu int,
	injected fault.Fault,
) result.Run {
	started := time.Now().UTC()
	faultName := ""
	if injected != nil {
		faultName = injected.Name()
	}

	run := result.Run{
		Group:   test.Group,
		ID:      test.ID,
		Fault:   faultName,
		State:   result.StateNotMeasured,
		Verdict: result.VerdictFail,
		Detail:  "",
		Error:   "",
		Checks:  nil,
		Settings: result.Settings{
			ConfigPath: opts.ConfigPath,
			MTU:        mtu,
			Duration:   opts.Duration,
			Allow:      opts.Allow,
		},
		Build:    version.Current(),
		Started:  started,
		Finished: started,
	}

	if missing, notApplicable := MissingTestCapability(test, cfg); notApplicable {
		run.State = result.StateNotApplicable
		run.Verdict = result.VerdictNotApplicable
		run.Detail = fmt.Sprintf("gateway lacks required capability %q", missing)
		run.Finished = time.Now().UTC()

		return run
	}

	journal := newUndoJournal()
	err := journal.runWithCleanup(
		ctx,
		func(runCtx context.Context) error {
			return exec.executeRunBody(runCtx, journal, test, cfg, mtu, injected, &run)
		},
	)
	if err != nil {
		run.State = result.StateNotMeasured
		run.Verdict = result.VerdictFail
		run.Error = err.Error()
	}

	run.Finished = time.Now().UTC()

	return run
}

func (exec *Runner) executeRunBody(
	runCtx context.Context,
	journal *undoJournal,
	test Test,
	cfg lab.Config,
	mtu int,
	injected fault.Fault,
	run *result.Run,
) error {
	if err := exec.applyMTUs(journal, cfg, mtu); err != nil {
		return err
	}

	if err := exec.runPreflightStep(runCtx, cfg); err != nil {
		return err
	}

	if err := exec.injectFaultStep(runCtx, journal, cfg, injected); err != nil {
		return err
	}

	testHandle := NewT(runCtx, cfg, mtu)
	testHandle.hooks = exec.buildRuntime(runCtx, journal, cfg)
	if test.Run != nil {
		test.Run(testHandle)
	}

	state, verdict, checks, errText := testHandle.Finalize()
	run.State = state
	run.Verdict = verdict
	run.Checks = checks
	run.Error = errText

	return nil
}

func (exec *Runner) buildRuntime(
	runCtx context.Context,
	journal *undoJournal,
	cfg lab.Config,
) *tRuntime {
	waitHealth := exec.WaitGatewayHealthy
	if waitHealth == nil {
		waitHealth = defaultWaitGatewayHealthy
	}

	waitSoak := exec.WaitSoak
	if waitSoak == nil {
		waitSoak = defaultWaitSoak
	}

	var activeClient *gateway.Client

	return &tRuntime{
		journal:         journal,
		listen:          exec.ListenPacket,
		watchRoutes:     exec.WatchRoutes,
		readPortStats:   exec.ReadPortStats,
		verifyMgmtRoute: exec.VerifyManagementRoute,
		beginRestartFn: func() {
			if activeClient == nil {
				if dialed, err := gateway.Dial(
					runCtx,
					cfg.Gateway,
					host.VerifyManagementRoute,
				); err == nil {
					activeClient = dialed
					journal.record("gateway-client", dialed.Close)
				}
			}

			if activeClient != nil {
				activeClient.BeginRestartWindow()
			}
		},
		waitGatewayHealthyFn: func(ctx context.Context, timeout time.Duration) error {
			err := waitHealth(ctx, cfg, timeout)
			if err == nil && activeClient != nil {
				activeClient.EndRestartWindow()
			}

			return err
		},
		waitSoakFn:            waitSoak,
		managementInterface:   cfg.Gateway.ManagementInterface,
		defaultTrafficRatePPS: exec.DefaultTrafficRatePPS,
	}
}

func (exec *Runner) applyMTUs(
	journal *undoJournal,
	cfg lab.Config,
	mtu int,
) error {
	if mtu <= 0 || exec.SetMTU == nil {
		return nil
	}

	if err := applyMTUWithJournal(journal, exec.SetMTU, cfg.LoadHost.Probe, mtu); err != nil {
		return err
	}

	return applyMTUWithJournal(journal, exec.SetMTU, cfg.LoadHost.ISP, mtu)
}

func (exec *Runner) runPreflightStep(runCtx context.Context, cfg lab.Config) error {
	if exec.BuildPreflight == nil {
		return nil
	}

	preCtx, cancelPre := context.WithTimeout(runCtx, preflightTimeout)
	defer cancelPre()

	probes, cleanupProbes, err := exec.BuildPreflight(preCtx, cfg)
	if err != nil {
		return err
	}

	if cleanupProbes != nil {
		defer cleanupProbes()
	}

	return RunPreflight(preCtx, cfg, probes)
}

func (exec *Runner) injectFaultStep(
	runCtx context.Context,
	journal *undoJournal,
	cfg lab.Config,
	injected fault.Fault,
) error {
	if injected == nil {
		return nil
	}

	targetFn := exec.FaultTarget
	if targetFn == nil {
		targetFn = defaultFaultTarget
	}

	cleanupFault, err := injected.Apply(runCtx, targetFn(cfg))
	if err != nil {
		slog.Error("inject fault failed", "fault", injected.Name(), "err", err)

		return fmt.Errorf("inject fault %s: %w", injected.Name(), err)
	}

	journal.record("fault:"+injected.Name(), cleanupFault)

	return nil
}

func applyMTUWithJournal(
	journal *undoJournal,
	setMTU func(nsName string, iface string, mtu int) (int, error),
	port lab.NamespacePort,
	mtu int,
) error {
	prev, err := setMTU(port.Namespace, port.Interface, mtu)
	if err != nil {
		slog.Error("apply mtu failed", "ns", port.Namespace, "iface", port.Interface, "err", err)

		return fmt.Errorf("set mtu %d on %s/%s: %w", mtu, port.Namespace, port.Interface, err)
	}

	if prev != mtu {
		journal.record(
			fmt.Sprintf("mtu:%s/%s", port.Namespace, port.Interface),
			func() error {
				_, restoreErr := setMTU(port.Namespace, port.Interface, prev)

				return restoreErr
			},
		)
	}

	return nil
}

func resolveMTUs(test Test, opts RunOptions) []int {
	if opts.MTU > 0 {
		return []int{opts.MTU}
	}

	if len(test.MTUs) > 0 {
		return test.MTUs
	}

	return []int{0}
}

func firstMTU(test Test, opts RunOptions) int {
	mtus := resolveMTUs(test, opts)

	return mtus[0]
}

func pairedCheckFailed(run result.Run, wantCheck string) bool {
	for _, chk := range run.Checks {
		if chk.Name == wantCheck && chk.Verdict == result.VerdictFail {
			return true
		}
	}

	return false
}

func defaultFaultTarget(cfg lab.Config) fault.Target {
	return fault.Target{
		ISPNamespace:   cfg.LoadHost.ISP.Namespace,
		ISPInterface:   cfg.LoadHost.ISP.Interface,
		RouteNamespace: cfg.LoadHost.TestRoute.Namespace,
		RoutePrefix:    cfg.LoadHost.TestRoute.Prefix,
		RouteGateway:   cfg.LoadHost.TestRoute.Gateway,
		RouteInterface: cfg.LoadHost.TestRoute.Interface,
		InstallDrop:    host.InstallDropRule,
		DeleteRoute:    host.DelRoute,
		AddRoute:       host.AddRoute,
	}
}

func defaultWaitSoak(ctx context.Context) error {
	timer := time.NewTimer(defaultSoakDuration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		slog.Error("soak canceled", "err", ctx.Err())

		return fmt.Errorf("soak canceled: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

func defaultWaitGatewayHealthy(
	ctx context.Context,
	cfg lab.Config,
	timeout time.Duration,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(healthPollCadence)
	defer ticker.Stop()

	for {
		if healthy := checkGatewayHealthyOnce(waitCtx, cfg); healthy {
			return nil
		}

		select {
		case <-waitCtx.Done():
			slog.Error("gateway did not become healthy before timeout", "err", waitCtx.Err())

			return fmt.Errorf("%w: %w", ErrGatewayUnhealthy, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func checkGatewayHealthyOnce(ctx context.Context, cfg lab.Config) bool {
	client, err := gateway.Dial(ctx, cfg.Gateway, host.VerifyManagementRoute)
	if err != nil {
		return false
	}

	defer func() { _ = client.Close() }()

	health, err := client.GetHealth(ctx)
	if err != nil {
		return false
	}

	if !health.GetIpv4Ok() || !health.GetIpv6Ok() {
		return false
	}

	client.EndRestartWindow()

	return true
}

func defaultDetectCapabilities(ctx context.Context, cfg lab.Config) ([]lab.Capability, error) {
	client, err := gateway.Dial(ctx, cfg.Gateway, host.VerifyManagementRoute)
	if err != nil {
		slog.Error("dial gateway for capabilities failed", "err", err)

		return nil, fmt.Errorf("dial gateway: %w", err)
	}

	defer func() { _ = client.Close() }()

	var caps []lab.Capability
	rules, err := client.GetOVSRules(ctx)
	if err != nil {
		slog.Error("read ovs rules for capabilities failed", "err", err)

		return nil, fmt.Errorf("read ovs rules: %w", err)
	}

	if rules.GetConfigured() {
		caps = append(caps, lab.OpenFlowDataplane)
	}

	metrics, err := client.ReadCardMetrics(ctx)
	if err == nil && metrics.GetSummary().GetDpFlowsOffloaded() > 0 {
		caps = append(caps, lab.HardwareOffload)
	}

	if info, linkErr := host.ReadLink(
		cfg.LoadHost.Probe.Namespace,
		cfg.LoadHost.Probe.Interface,
	); linkErr == nil && info.LinkUp && info.SpeedMbps > 0 {
		caps = append(caps, lab.PhysicalLinks)
	}

	return caps, nil
}

func defaultBuildPreflight(
	ctx context.Context,
	cfg lab.Config,
) (PreflightProbes, func(), error) {
	client, err := gateway.Dial(ctx, cfg.Gateway, host.VerifyManagementRoute)
	if err != nil {
		slog.Error("dial gateway for preflight failed", "err", err)

		return PreflightProbes{}, nil, fmt.Errorf("dial gateway for preflight: %w", err)
	}

	cleanup := func() { _ = client.Close() }
	probes := PreflightProbes{
		WaitFreshCounters: func(waitCtx context.Context, required int) error {
			if _, waitErr := client.WaitFreshCardMetrics(waitCtx, required); waitErr != nil {
				slog.Error("wait fresh gateway metrics failed", "err", waitErr)

				return fmt.Errorf("gateway fresh metrics: %w", waitErr)
			}

			return readFreshLoadHostCounters(cfg, required)
		},
		SendProbePackets: func(pktCtx context.Context, count uint64) (uint64, uint64, error) {
			return sendPreflightPackets(pktCtx, cfg, count)
		},
		WatchAndToggleRoute: watchAndToggleTestRoute,
		ReadLink:            host.ReadLink,
	}

	return probes, cleanup, nil
}

func readFreshLoadHostCounters(cfg lab.Config, required int) error {
	for range required {
		if _, statErr := host.ReadPortStats(
			cfg.LoadHost.Probe.Namespace,
			cfg.LoadHost.Probe.Interface,
		); statErr != nil {
			slog.Error("read probe port stats failed", "err", statErr)

			return fmt.Errorf("probe port stats: %w", statErr)
		}

		if _, statErr := host.ReadPortStats(
			cfg.LoadHost.ISP.Namespace,
			cfg.LoadHost.ISP.Interface,
		); statErr != nil {
			slog.Error("read isp port stats failed", "err", statErr)

			return fmt.Errorf("isp port stats: %w", statErr)
		}
	}

	return nil
}

func watchAndToggleTestRoute(
	watchCtx context.Context,
	route lab.RouteSpec,
) ([]host.RouteEvent, error) {
	watcher, watchErr := host.WatchRoutes(watchCtx, route.Namespace)
	if watchErr != nil {
		slog.Error("start route watcher failed", "ns", route.Namespace, "err", watchErr)

		return nil, fmt.Errorf("watch routes: %w", watchErr)
	}
	defer watcher.Close()

	if addErr := host.AddRoute(
		route.Namespace,
		route.Prefix,
		route.Gateway,
		route.Interface,
	); addErr != nil {
		slog.Error("add preflight temp route failed", "prefix", route.Prefix, "err", addErr)

		return nil, fmt.Errorf("add temp route: %w", addErr)
	}

	if delErr := host.DelRoute(
		route.Namespace,
		route.Prefix,
		route.Gateway,
		route.Interface,
	); delErr != nil {
		slog.Error("remove preflight temp route failed", "prefix", route.Prefix, "err", delErr)

		return nil, fmt.Errorf("remove temp route: %w", delErr)
	}

	return watcher.Events(), nil
}

func sendPreflightPackets(
	ctx context.Context,
	cfg lab.Config,
	count uint64,
) (uint64, uint64, error) {
	streams, err := BuildSingleISPStreams(
		cfg,
		loadgen.BothFamilies,
		loadgen.BothDirections,
		defaultSingleISPRatePPS,
		count,
	)
	if err != nil {
		slog.Error("build preflight streams failed", "err", err)

		return 0, 0, fmt.Errorf("build preflight streams: %w", err)
	}

	traffic, err := loadgen.Start(ctx, streams, host.ListenPacket)
	if err != nil {
		slog.Error("start preflight traffic failed", "err", err)

		return 0, 0, fmt.Errorf("start preflight traffic: %w", err)
	}

	if err := traffic.Wait(ctx); err != nil {
		slog.Error("wait preflight traffic failed", "err", err)

		return 0, 0, fmt.Errorf("wait preflight traffic: %w", err)
	}

	snap := traffic.Snapshot()

	return snap.Sent, snap.Received, nil
}
