package ovs

// controller invokes Setup after the OVS module loads settings and binds any
// lease values. Bridge startup and rule updates use independent deadlines.
//
// Example:
//
//	Setup(ctx, settings, health) -> reconciles br-mwan ports and rule bundle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// ApplyOutcome classifies the switch forwarding state
// after an OVS configuration apply attempt.
type ApplyOutcome int

// Switch forwarding outcomes reported by the OVS module.
const (
	// ApplyOutcomeUnknown means switch forwarding
	// state cannot be confirmed.
	ApplyOutcomeUnknown ApplyOutcome = iota
	// ApplyOutcomeApplied means the latest desired
	// rules committed on the active switch connection.
	ApplyOutcomeApplied
	// ApplyOutcomeRejectedRestored means OVS rejected
	// a change and prior ports were verified restored.
	ApplyOutcomeRejectedRestored
	// ApplyOutcomeRestorePending means OVS rejected a
	// change and rollback timed out or hit a socket
	// error while prior rules still forward.
	ApplyOutcomeRestorePending
)

// String returns a human-readable label for o.
//
// Callstack: logging > OVS > [outcome label]
//
// Called by:
//
//	test diagnostics and status formatting
//
// What it does:
//  1. Maps each ApplyOutcome constant to a short
//     kebab-case label for logs and assertions.
//
// Example:
//
//	ApplyOutcomeRestorePending.String() returns
//	"restore-pending".
func (o ApplyOutcome) String() string {
	switch o {
	case ApplyOutcomeApplied:
		return "applied"
	case ApplyOutcomeRejectedRestored:
		return "rejected-restored"
	case ApplyOutcomeRestorePending:
		return "restore-pending"
	case ApplyOutcomeUnknown:
		return startupStateUnknown
	default:
		return startupStateUnknown
	}
}

// ForwardingActive reports whether confirmed forwarding
// rules remain installed on the switch for o.
//
// Callstack: readiness > OVS > [outcome check]
//
// Called by:
//
//	module.OpenFlowApplied (module.go)
//	Dataplane.EvaluateReadiness (readiness.go)
//
// What it does:
//  1. Returns true when desired rules are applied,
//     when prior rules were restored after a
//     rejection, or while rollback verification is
//     still pending on an active switch connection.
//
// Example:
//
//	When a port edit is rejected and rollback times
//	out while prior rules still forward, returns
//	true so BGP routes stay announced.
func (o ApplyOutcome) ForwardingActive() bool {
	return o == ApplyOutcomeApplied ||
		o == ApplyOutcomeRejectedRestored ||
		o == ApplyOutcomeRestorePending
}

// Setup configures an OVS bridge, its ports, and
// its OpenFlow rules in one pass.
//
// Callstack: tests > [OVS setup] > OpenFlow
//
// Called by:
//
//	direct callers and integration tests
//
// Calls:
//   - setupWithInstaller -> setupWithAlert
//     (setup.go)
//   - installOpenFlow (openflow.go)
//
// What it does:
//  1. Runs bridge and port reconciliation
//     through runSetupSteps and reconcileBridge.
//  2. Installs mwan rules and groups in one
//     bundle while keeping rules from other
//     controllers.
//
// Example:
//
//	When wan-a is unhealthy, Setup leaves the
//	wan-a bucket out of its OpenFlow group.
func Setup(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
) error {
	return setupWithInstaller(parent, config, health, false, installOpenFlow)
}

// setupMode reconciles the OVS bridge, ports, and
// OpenFlow bundle with slow-apply alerts.
//
// Callstack: OVS > worker > [bridge setup] > OpenFlow
//
// Called by:
//
//	module.applyRequest or applyWithMonitor
//	(apply.go)
//
// Calls:
//   - setupWithAlert (setup.go)
//   - installOpenFlow (openflow.go)
//
// What it does:
//  1. If skipPorts is set, updates OpenFlow
//     rules only via installRulesOnly.
//  2. Otherwise snapshots ports, reconciles the
//     bridge, installs OpenFlow rules, and rolls
//     back if OVS rejects a step.
func setupMode(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	alert slowAlert,
) error {
	return setupWithAlert(parent, config, health, refreshTable0, installOpenFlow, alert)
}

type portRollbackError struct {
	err           error
	restoredPorts []ovsconfig.Port
	createdBridge bool
}

func (e *portRollbackError) Error() string { return e.err.Error() }

func (e *portRollbackError) Unwrap() error { return e.err }

type portRollbackPendingError struct {
	err         error
	rollbackErr error
}

func (e *portRollbackPendingError) Error() string {
	return fmt.Sprintf("%v (rollback pending: %v)", e.err, e.rollbackErr)
}

func (e *portRollbackPendingError) Unwrap() []error {
	return []error{e.err, e.rollbackErr}
}

type portRollbackFailedError struct {
	err         error
	rollbackErr error
}

func (e *portRollbackFailedError) Error() string {
	return fmt.Sprintf("%v (rollback failed: %v)", e.err, e.rollbackErr)
}

func (e *portRollbackFailedError) Unwrap() []error {
	return []error{e.err, e.rollbackErr}
}

type setupStateKey struct{}

type setupContextState struct {
	skipPorts          bool
	loadSnapshot       func(string) *portSnapshot
	saveSnapshot       func(string, *portSnapshot)
	clearSnapshot      func(string)
	acquireDatabase    func(context.Context, string) (databaseClient, error)
	pendingOmitted     []OmittedRule
	reportOmitted      func([]OmittedRule)
	pendingCTFlush     []ctNATBinding
	previousDesiredNAT []ctNATBinding
	reportDesiredNAT   func([]ctNATBinding)
	reconcileTraps     func(context.Context, []packettrap.Trap) error
}

func openSetupDatabase(
	ctx context.Context,
	socket string,
) (databaseClient, func(), error) {
	if state := setupStateFromContext(ctx); state != nil && state.acquireDatabase != nil {
		database, err := state.acquireDatabase(ctx, socket)
		if err != nil {
			return databaseClient{}, func() {}, err
		}

		return database, func() {}, nil
	}

	database, err := connect(ctx, socket)
	if err != nil {
		return databaseClient{}, func() {}, err
	}

	return database, func() { database.Close() }, nil
}

func withSetupState(parent context.Context, state *setupContextState) context.Context {
	return context.WithValue(parent, setupStateKey{}, state)
}

func setupStateFromContext(ctx context.Context) *setupContextState {
	state, _ := ctx.Value(setupStateKey{}).(*setupContextState)

	return state
}

type ruleInstaller func(
	context.Context,
	databaseClient,
	ovsconfig.Config,
	map[string]wanstate.MemberHealth,
	bool,
) error

type setupDriver struct {
	snapshot  func() (*portSnapshot, error)
	preflight func(*portSnapshot) error
	reconcile func() error
	install   func() error
	restore   func(*portSnapshot) error
}

func isOVSRejection(err error) bool {
	if isCTFlushError(err) {
		return false
	}

	if errors.Is(err, errOpenFlowRejected) ||
		errors.Is(err, errInterfaceRejected) ||
		errors.Is(err, errRenumber) {
		return true
	}

	return errors.Is(err, errInterfaceMTU) &&
		!errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, os.ErrDeadlineExceeded) &&
		!errors.Is(err, context.Canceled) &&
		!isSocketCloseError(err)
}

func isTimeoutOrSocketClose(err error) bool {
	if err == nil || isOVSRejection(err) {
		return false
	}

	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		isSocketCloseError(err)
}

func isRollbackPendingError(err error) bool {
	_, ok := errors.AsType[*portRollbackPendingError](err)

	return ok
}

func isRollbackFailedError(err error) bool {
	_, ok := errors.AsType[*portRollbackFailedError](err)

	return ok
}

func isPureOVSRejection(err error) bool {
	if err == nil {
		return false
	}

	if _, ok := errors.AsType[*portRollbackError](err); ok {
		return false
	}

	if isRollbackPendingError(err) || isRollbackFailedError(err) {
		return false
	}

	return isOVSRejection(err)
}

func isTransientOVSError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}

	if isRollbackPendingError(err) {
		return true
	}

	if isOVSRejection(err) {
		return false
	}

	return isTimeoutOrSocketClose(err) ||
		errors.Is(err, errStartupPreservationRead) ||
		errors.Is(err, errMonitorDisconnected) ||
		errors.Is(err, errOpenFlowBridge) ||
		errors.Is(err, errSwitchRow) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED)
}

func rollbackAfterStepError(
	parent context.Context,
	bridge string,
	snapshot *portSnapshot,
	restore func(*portSnapshot) error,
	err error,
	logMessage string,
) error {
	if snapshot == nil || !snapshot.changed || !isOVSRejection(err) {
		return err
	}

	rollbackErr := restore(snapshot)
	if rollbackErr != nil {
		slog.ErrorContext(parent, logMessage, "bridge", bridge, "err", rollbackErr)
		if isTimeoutOrSocketClose(rollbackErr) {
			return &portRollbackPendingError{
				err:         err,
				rollbackErr: rollbackErr,
			}
		}

		return &portRollbackFailedError{
			err:         err,
			rollbackErr: rollbackErr,
		}
	}

	return &portRollbackError{
		err:           err,
		restoredPorts: snapshotOwnedPorts(bridge, snapshot),
		createdBridge: snapshot.createdBridge,
	}
}

func resolveSetupSnapshot(
	bridge string,
	current *portSnapshot,
	state *setupContextState,
) *portSnapshot {
	if state == nil || state.loadSnapshot == nil {
		return current
	}

	saved := state.loadSnapshot(bridge)
	if saved == nil {
		return current
	}

	merged := clonePortSnapshot(saved)
	merged.changed = true
	if !merged.createdBridge && current != nil {
		merged.bridge = current.bridge
	}

	return merged
}

func clearSavedSnapshot(state *setupContextState, bridge string) {
	if state != nil && state.clearSnapshot != nil {
		state.clearSnapshot(bridge)
	}
}

func clearSavedSnapshotOnRollback(state *setupContextState, bridge string, err error) {
	if _, ok := errors.AsType[*portRollbackError](err); ok {
		clearSavedSnapshot(state, bridge)
	}
}

// runSetupSteps runs bridge snapshot, preflight,
// port sync, and OpenFlow install in order,
// rolling back ports when OVS rejects a step.
//
// Callstack: OVS > bridge setup > [steps] > OpenFlow
//
// Called by:
//
//	setupMode / Setup -> setupWithAlert
//	(setup.go)
//
// Calls:
//   - driver.snapshot, driver.preflight
//   - driver.reconcile, driver.install
//   - rollbackAfterStepError (setup.go)
//
// What it does:
//  1. If skipPorts is set, runs install directly.
//  2. Otherwise snapshots ports and checks the
//     existing bridge when OpenFlow is set.
//  3. Reconciles ports, installs OpenFlow rules,
//     and restores ports if OVS rejects a step.
func runSetupSteps(
	parent context.Context,
	bridge string,
	hasOpenFlow bool,
	driver setupDriver,
) error {
	state := setupStateFromContext(parent)
	if state != nil && state.skipPorts {
		if !hasOpenFlow {
			return nil
		}

		return driver.install()
	}

	current, err := driver.snapshot()
	if err != nil {
		return err
	}

	snapshot := resolveSetupSnapshot(bridge, current, state)
	if hasOpenFlow && snapshot != nil && snapshot.changed && !snapshot.createdBridge &&
		driver.preflight != nil {
		if err := driver.preflight(snapshot); err != nil {
			return err
		}
	}

	if state != nil && state.saveSnapshot != nil && snapshot != nil && snapshot.changed {
		state.saveSnapshot(bridge, snapshot)
	}

	if err := driver.reconcile(); err != nil {
		rolledErr := rollbackAfterStepError(
			parent,
			bridge,
			snapshot,
			driver.restore,
			err,
			"OVS bridge rollback failed after port reconciliation error",
		)
		clearSavedSnapshotOnRollback(state, bridge, rolledErr)

		return rolledErr
	}

	if !hasOpenFlow {
		clearSavedSnapshot(state, bridge)

		return nil
	}

	if err := driver.install(); err != nil {
		if isCTFlushError(err) {
			clearSavedSnapshot(state, bridge)

			return err
		}

		rolledErr := rollbackAfterStepError(
			parent,
			bridge,
			snapshot,
			driver.restore,
			err,
			"OVS bridge rollback failed after OpenFlow installation error",
		)
		clearSavedSnapshotOnRollback(state, bridge, rolledErr)

		return rolledErr
	}

	clearSavedSnapshot(state, bridge)

	return nil
}

func setupWithInstaller(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	install ruleInstaller,
) error {
	return setupWithAlert(
		parent,
		config,
		health,
		refreshTable0,
		install,
		slowAlert{onSlow: nil},
	)
}

func installRulesOnly(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	install ruleInstaller,
	alert slowAlert,
) error {
	if config.OpenFlow == nil {
		return nil
	}

	notifySlow := alert.once()
	updateCtx, cancelUpdate := startUpdateTimeout(
		parent,
		time.Duration(config.OpenFlow.UpdateTimeoutMillis)*time.Millisecond,
	)
	defer cancelUpdate()

	database, releaseDB, err := openSetupDatabase(updateCtx, config.Socket)
	if err != nil {
		return finishOpenFlowError(parent, updateCtx, notifySlow, err)
	}
	defer releaseDB()

	stopClose := closeOnContextDone(updateCtx, database)
	defer stopClose()

	err = install(updateCtx, database, config, health, refreshTable0)

	return finishOpenFlowError(parent, updateCtx, notifySlow, err)
}

func setupWithAlert(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	install ruleInstaller,
	alert slowAlert,
) error {
	if health == nil && hasConditions(config) {
		return errHealthStore
	}

	if err := validateExpressions(parent, config); err != nil {
		return err
	}

	if state := setupStateFromContext(parent); state != nil && state.skipPorts {
		return installRulesOnly(parent, config, health, refreshTable0, install, alert)
	}

	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	setupCtx, cancelSetup := startStartupTimeout(parent, timeout)
	defer cancelSetup()

	notifySlow := alert.once()
	stopSlowWatch := context.AfterFunc(
		setupCtx,
		func() {
			if errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) && notifySlow != nil {
				notifySlow()
			}
		},
	)
	finishSetup := func() {
		if !stopSlowWatch() &&
			errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) &&
			notifySlow != nil {
			notifySlow()
		}

		cancelSetup()
	}
	defer finishSetup()

	database, releaseDB, err := openSetupDatabase(setupCtx, config.Socket)
	if err != nil {
		var empty databaseClient

		return finishStartupError(parent, setupCtx, empty, notifySlow, err)
	}
	defer releaseDB()

	sharedAlert := slowAlert{onSlow: notifySlow}
	driver := buildSetupDriver(
		parent,
		setupCtx,
		database,
		config,
		health,
		refreshTable0,
		timeout,
		install,
		notifySlow,
		sharedAlert,
		finishSetup,
	)

	return runSetupSteps(parent, config.Bridge, config.OpenFlow != nil, driver)
}

func buildSetupDriver(
	parent context.Context,
	setupCtx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	timeout time.Duration,
	install ruleInstaller,
	notifySlow func(),
	sharedAlert slowAlert,
	finishSetup func(),
) setupDriver {
	return setupDriver{
		snapshot: func() (*portSnapshot, error) {
			stopClose := closeOnContextDone(setupCtx, database)
			defer stopClose()

			snapshot, err := snapshotBridgePorts(setupCtx, database, config)
			if err != nil {
				return nil, finishStartupError(parent, setupCtx, database, notifySlow, err)
			}

			return snapshot, nil
		},
		preflight: func(snapshot *portSnapshot) error {
			err := checkExistingOpenFlowBridge(
				setupCtx,
				snapshot.bridge,
				config.OpenFlow,
				notifySlow,
			)
			if err == nil {
				return nil
			}

			return finishStartupError(parent, setupCtx, database, notifySlow, err)
		},
		reconcile: func() error {
			defer finishSetup()

			return reconcileBridge(setupCtx, database, config, sharedAlert)
		},
		install: func() error {
			updateCtx, cancelUpdate := startUpdateTimeout(
				parent,
				time.Duration(config.OpenFlow.UpdateTimeoutMillis)*time.Millisecond,
			)
			defer cancelUpdate()

			stopClose := closeOnContextDone(updateCtx, database)
			defer stopClose()

			err := install(updateCtx, database, config, health, refreshTable0)

			return finishOpenFlowError(parent, updateCtx, notifySlow, err)
		},
		restore: func(snapshot *portSnapshot) error {
			return snapshot.restore(parent, database, timeout, config.StatusPollMillis, sharedAlert)
		},
	}
}
