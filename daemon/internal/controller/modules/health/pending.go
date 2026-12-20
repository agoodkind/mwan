package health

// Health probes can exceed the initial reconcile wait on startup and continue
// in the background. Forwarding readiness queries this status so an address
// family stays undetermined until the initial probe cycle completes.
//
// Example:
//
//	startup probe exceeds 5s wait -> StartupProbePending reports true
//	background probe finishes -> StartupProbePending reports false

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

var errStartupProbePanicked = errors.New("health: startup probe cycle panicked")

// StartupProbePending reports whether a reconcile startup probe cycle is still
// running in the background.
//
// When Reconcile returns after startupCycleWait expires, the probe cycle
// finishes asynchronously and triggers another reconcile pass. Callers check
// this method so undetermined address families stay undetermined until that
// cycle completes.
//
//	if healthModule.StartupProbePending() {
//		return forwardingready.StatusNotDetermined
//	}
func (m *Module) StartupProbePending() bool {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()

	return m.reconcileCycleRunning
}

func (m *Module) runStartupProbeCycle(ctx context.Context, log *slog.Logger) error {
	cycleDone := make(chan error, 1)
	timedOut := false
	m.observationWorkers.Go(func() {
		var cycleErr error
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					ctx,
					"health: startup probe cycle panicked",
					"err",
					fmt.Sprint(recovered),
				)
				cycleErr = fmt.Errorf("%w: %v", errStartupProbePanicked, recovered)
			}

			m.reconcileMu.Lock()
			m.reconcileCycleRunning = false
			if cycleErr != nil {
				m.reconcilePending = true
			}

			notify := timedOut
			m.reconcileMu.Unlock()
			cycleDone <- cycleErr
			if notify && m.Env != nil && m.Env.RequestReconcile != nil {
				m.Env.RequestReconcile("health startup probe cycle completed")
			}
		}()

		if err := ctx.Err(); err != nil {
			cycleErr = err

			return
		}

		cycleErr = m.runCycle(ctx, log)
	})

	deadline := time.NewTimer(startupCycleWait)
	defer deadline.Stop()

	select {
	case err := <-cycleDone:
		return err
	case <-ctx.Done():
		err := ctx.Err()
		log.WarnContext(
			ctx,
			"health: reconcile canceled while waiting for startup probe",
			"err",
			err,
		)

		return fmt.Errorf("health: reconcile canceled: %w", err)
	case <-deadline.C:
		m.reconcileMu.Lock()
		stillRunning := m.reconcileCycleRunning
		if stillRunning {
			timedOut = true
		}

		m.reconcileMu.Unlock()
		if !stillRunning && m.Env != nil && m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("health startup probe cycle completed")
		}

		log.InfoContext(
			ctx,
			"health: startup probe cycle still running; continuing the reconcile pass",
			"wait",
			startupCycleWait.String(),
		)

		return nil
	}
}
