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
	skipPorts bool,
	alert slowAlert,
) error {
	return setupWithAlert(parent, config, health, skipPorts, installOpenFlow, alert)
}

type portRollbackError struct {
	err error
}

func (e *portRollbackError) Error() string { return e.err.Error() }

func (e *portRollbackError) Unwrap() error { return e.err }

type portBackoffError struct {
	err          error
	ports        []ovsconfig.Port
	bridgeAbsent bool
}

func (e *portBackoffError) Error() string { return e.err.Error() }

func (e *portBackoffError) Unwrap() error { return e.err }

type ruleInstaller func(
	context.Context,
	databaseClient,
	ovsconfig.Config,
	map[string]wanstate.MemberHealth,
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
		!errors.Is(err, context.Canceled)
}

func rollbackAfterStepError(
	parent context.Context,
	bridge string,
	snapshot *portSnapshot,
	restore func(*portSnapshot) error,
	err error,
	logMessage string,
) error {
	if snapshot == nil || !snapshot.changed {
		return err
	}

	rollbackErr := restore(snapshot)
	if rollbackErr != nil {
		slog.ErrorContext(parent, logMessage, "bridge", bridge, "err", rollbackErr)

		return errors.Join(err, rollbackErr)
	}

	if isOVSRejection(err) {
		return &portRollbackError{err: err}
	}

	return &portBackoffError{
		err:          err,
		ports:        snapshotOwnedPorts(bridge, snapshot.ports),
		bridgeAbsent: snapshot.createdBridge,
	}
}

func runSetupSteps(
	parent context.Context,
	bridge string,
	hasOpenFlow bool,
	skipPorts bool,
	driver setupDriver,
) error {
	if skipPorts {
		if !hasOpenFlow {
			return nil
		}

		return driver.install()
	}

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
	skipPorts bool,
	install ruleInstaller,
) error {
	return setupWithAlert(
		parent,
		config,
		health,
		skipPorts,
		install,
		slowAlert{after: nil, onSlow: nil},
	)
}

func setupWithAlert(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	skipPorts bool,
	install ruleInstaller,
	alert slowAlert,
) error {
	if health == nil && hasConditions(config) {
		return errHealthStore
	}

	if err := validateExpressions(parent, config); err != nil {
		return err
	}

	if skipPorts && config.OpenFlow == nil {
		return nil
	}

	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	database, err := connect(parent, config.Socket)
	if err != nil {
		return err
	}
	defer database.Close()

	driver := setupDriver{
		snapshot: func() (*portSnapshot, error) {
			return snapshotBridgePorts(parent, database, config)
		},
		preflight: func(snapshot *portSnapshot) error {
			return checkExistingOpenFlowBridge(parent, snapshot.bridge, config.OpenFlow)
		},
		reconcile: func() error {
			return reconcileBridge(parent, database, config, alert)
		},
		install: func() error {
			update, cancelUpdate := context.WithTimeout(
				parent,
				time.Duration(config.OpenFlow.UpdateTimeoutMillis)*time.Millisecond,
			)
			defer cancelUpdate()

			return install(update, database, config, health)
		},
		restore: func(snapshot *portSnapshot) error {
			return snapshot.restore(parent, database, timeout, config.StatusPollMillis, alert)
		},
	}

	return runSetupSteps(parent, config.Bridge, config.OpenFlow != nil, skipPorts, driver)
}
