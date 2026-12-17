package ovs

// ifmgr invokes Setup after the OVS module loads settings and binds any lease
// values. Bridge startup and rule updates use independent deadlines.

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

// Setup configures an OVS bridge, its ports, and its OpenFlow rules.
//
// After ovs-vswitchd assigns ports, Setup replaces mwan's rules and groups
// in one OpenFlow bundle. Other controllers retain their rules.
//
// A bucket gated by healthy-connection "wan-a" stays out of its group while
// the probe reports that the connection is down.
//
//	health := map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthUnhealthy}}
//	if err := ovs.Setup(ctx, settings, health); err != nil {
//		return fmt.Errorf("configure bridge %s: %w", settings.Bridge, err)
//	}
func Setup(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
) error {
	return setupWithInstaller(parent, config, health, false, installOpenFlow)
}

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
	err error
}

func (e *portRollbackError) Error() string { return e.err.Error() }

func (e *portRollbackError) Unwrap() error { return e.err }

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

		return errors.Join(err, rollbackErr)
	}

	return &portRollbackError{err: err}
}

func runSetupSteps(
	parent context.Context,
	bridge string,
	hasOpenFlow bool,
	driver setupDriver,
) error {
	snapshot, err := driver.snapshot()
	if err != nil {
		return err
	}

	if hasOpenFlow && snapshot != nil && snapshot.changed && !snapshot.createdBridge &&
		driver.preflight != nil {
		if err := driver.preflight(snapshot); err != nil {
			return err
		}
	}

	if err := driver.reconcile(); err != nil {
		return rollbackAfterStepError(
			parent,
			bridge,
			snapshot,
			driver.restore,
			err,
			"OVS bridge rollback failed after port reconciliation error",
		)
	}

	if !hasOpenFlow {
		return nil
	}

	if err := driver.install(); err != nil {
		return rollbackAfterStepError(
			parent,
			bridge,
			snapshot,
			driver.restore,
			err,
			"OVS bridge rollback failed after OpenFlow installation error",
		)
	}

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
		slowAlert{after: nil, onSlow: nil},
	)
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

	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	setupCtx, cancelSetup := startStartupTimeout(parent, timeout, alert.after)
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
	defer func() {
		if !stopSlowWatch() &&
			errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) &&
			notifySlow != nil {
			notifySlow()
		}
	}()

	database, err := connect(setupCtx, config.Socket)
	if err != nil {
		return finishStartupError(parent, setupCtx, nil, notifySlow, err)
	}
	defer database.Close()

	sharedAlert := slowAlert{after: alert.after, onSlow: notifySlow}

	driver := setupDriver{
		snapshot: func() (*portSnapshot, error) {
			stopClose := closeOnContextDone(setupCtx, database.Client)
			defer stopClose()

			snapshot, err := snapshotBridgePorts(setupCtx, database, config)
			if err != nil {
				return nil, finishStartupError(parent, setupCtx, database.Client, notifySlow, err)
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

			return finishStartupError(parent, setupCtx, database.Client, notifySlow, err)
		},
		reconcile: func() error {
			return reconcileBridge(setupCtx, database, config, sharedAlert)
		},
		install: func() error {
			updateCtx, cancelUpdate := startUpdateTimeout(
				parent,
				time.Duration(config.OpenFlow.UpdateTimeoutMillis)*time.Millisecond,
			)
			defer cancelUpdate()

			stopClose := closeOnContextDone(updateCtx, database.Client)
			defer stopClose()

			err := install(updateCtx, database, config, health, refreshTable0)

			return finishOpenFlowError(parent, updateCtx, notifySlow, err)
		},
		restore: func(snapshot *portSnapshot) error {
			return snapshot.restore(parent, database, timeout, config.StatusPollMillis, sharedAlert)
		},
	}

	return runSetupSteps(parent, config.Bridge, config.OpenFlow != nil, driver)
}
