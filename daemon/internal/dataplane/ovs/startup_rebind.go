package ovs

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	ovscore "goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/daemon/internal/backends/libovs"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
)

const (
	openFlow15Protocol         = "OpenFlow15"
	startupRebindExpiredReason = "OVS startup rebind deadline expired"
)

var errStartupPreservationRead = ovscore.ErrStartupPreservationRead

type startupDeferDecision = ovscore.StartupDeferDecision

const (
	startupDeferProceed    = ovscore.StartupDeferProceed
	startupDeferWait       = ovscore.StartupDeferWait
	startupDeferReadFailed = ovscore.StartupDeferReadFailed
)

// ReadPreservedSwitch reports whether the configured bridge already exists and
// contains managed mwan OpenFlow rules.
//
// What it does:
//  1. Connects to the OpenFlow socket for settings.
//  2. Checks whether the bridge exists and still carries
//     managed mwan flows.
//
// Example:
//
//	running switch with managed flows -> true, nil
func ReadPreservedSwitch(
	ctx context.Context,
	settings ovsconfig.Config,
) (bool, error) {
	return readOVSPreservedSwitch(ctx, settings)
}

func readOVSPreservedSwitch(ctx context.Context, settings ovsconfig.Config) (bool, error) {
	if settings.OpenFlow == nil || settings.Socket == "" || settings.OpenFlow.Socket == "" {
		return false, nil
	}

	timeout := time.Duration(settings.OpenFlow.UpdateTimeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(settings.TimeoutMillis) * time.Millisecond
	}

	queryCtx, cancel := openflow.StartUpdateTimeout(ctx, timeout)
	defer cancel()

	database, releaseDB, err := openSetupDatabase(queryCtx, settings.Socket)
	if err != nil {
		return false, err
	}

	defer releaseDB()

	stopClose := ovsdb.CloseOnContextDone(queryCtx, database)
	defer stopClose()

	snapshot, err := ovsdb.SnapshotBridgePorts(queryCtx, database, settings)
	if err != nil {
		slog.ErrorContext(
			queryCtx,
			"Snapshotting bridge ports for rebind failed",
			"bridge",
			settings.Bridge,
			"err",
			err,
		)

		return false, fmt.Errorf("snapshot bridge ports for rebind: %w", err)
	}

	bridge := snapshot.Bridge()
	if snapshot.CreatedBridge() || snapshot.Changed() || bridge.DatapathID == nil ||
		!slices.Contains(bridge.Protocols, openFlow15Protocol) {
		return false, nil
	}

	client := openflow.NewClient(libovs.New())

	preserved, err := client.PreservesManagedConfig(
		queryCtx,
		settings.OpenFlow.Socket,
		*bridge.DatapathID,
		settings.OpenFlow,
	)
	if err != nil {
		return false, fmt.Errorf("check preserved OpenFlow config: %w", err)
	}

	return preserved, nil
}

func (m *module) anchorStartupDeadlineLocked(
	settings ovsconfig.Config,
	now time.Time,
) time.Time {
	if m.startupDeadline.IsZero() && settings.TimeoutMillis > 0 {
		m.startupDeadline = now.Add(time.Duration(settings.TimeoutMillis) * time.Millisecond)
	}

	return m.startupDeadline
}

func (m *module) stopStartupRetryTimerLocked() {
	if m.startupRetryStop != nil {
		m.startupRetryStop()
		m.startupRetryStop = nil
	}

	m.startupRetryDeadline = time.Time{}
	m.startupRetrySeq++
}

func (m *module) clearStartupRebindLocked() {
	m.stopStartupRetryTimerLocked()
	m.startupDeadline = time.Time{}
	m.startupSetupRan = false
	m.startupTimeoutExceeded = false
	m.startupTimeout = 0
}

func (m *module) completeStartupRebindLocked() {
	m.stopStartupRetryTimerLocked()
	m.startupDeadline = time.Time{}
	m.startupSetupRan = true
	m.startupTimeoutExceeded = false
	m.startupTimeout = 0
}

func (m *module) scheduleStartupRetryLocked(
	ctx context.Context,
	deadline time.Time,
	now time.Time,
) bool {
	if m.hasApplied || deadline.IsZero() || ctx.Err() != nil {
		return false
	}

	wait := deadline.Sub(now)
	if wait <= 0 {
		m.stopStartupRetryTimerLocked()

		return true
	}

	if m.startupRetryStop != nil && m.startupRetryDeadline.Equal(deadline) {
		return false
	}

	m.stopStartupRetryTimerLocked()

	seq := m.startupRetrySeq
	stop := m.scheduleRetryTimerLocked(
		ctx,
		wait,
		"OVS startup rebind timer panicked",
		func() { m.onStartupRetryTimer(seq) },
	)
	if stop == nil {
		return false
	}

	m.startupRetryDeadline = deadline
	m.startupRetryStop = stop

	return false
}

func (m *module) onStartupRetryTimer(seq uint64) {
	m.Lock()
	active := m.startupRetrySeq == seq && !m.hasApplied
	if active {
		m.startupRetryStop = nil
		m.startupRetryDeadline = time.Time{}
	}

	m.Unlock()

	if active && m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile(startupRebindExpiredReason)
	}
}

func (m *module) evaluateStartupDeferral(
	ctx context.Context,
	req reconcileRequest,
	previouslyApplied bool,
) (startupDeferDecision, error) {
	if previouslyApplied || !req.startupPending {
		return startupDeferProceed, nil
	}

	m.Lock()
	reader := m.readPreservedSwitch
	m.Unlock()

	if reader == nil {
		reader = readOVSPreservedSwitch
	}

	preserved, err := reader(ctx, req.settings)
	if err != nil {
		slog.WarnContext(
			ctx,
			"OVS startup preservation check failed; preserving switch rules",
			"bridge",
			req.settings.Bridge,
			"err",
			err,
		)

		return startupDeferReadFailed, fmt.Errorf("%w: %w", errStartupPreservationRead, err)
	}

	if !preserved {
		return startupDeferProceed, nil
	}

	if !req.startupDeadline.IsZero() && !time.Now().Before(req.startupDeadline) {
		timeout := time.Duration(req.settings.TimeoutMillis) * time.Millisecond
		m.recordStartupTimeout(ctx, req.settings.Bridge, timeout)

		return startupDeferWait, nil
	}

	slog.InfoContext(
		ctx,
		"Deferring partial OVS startup bundle while switch preserves managed rules",
		"bridge",
		req.settings.Bridge,
		"deadline",
		req.startupDeadline,
	)

	return startupDeferWait, nil
}
