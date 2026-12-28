package ovs

// Startup lease-rebind deferral keeps preserved OpenFlow rules intact on a
// daemon restart while DHCPv4, DHCPv6-PD, and next-hop MAC values rebind.
// Cold boots, switch daemon restarts, and port edits run normal bridge and
// rule installation immediately.
//
// Example:
//
//	existing br-mwan has managed rules + DHCPv4 acquiring -> defer bundle
//	DHCPv4, DHCPv6-PD, and gateway MAC resolve -> install full atomic bundle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

var errStartupPreservationRead = errors.New("OVS startup preservation check failed")

type startupDeferDecision uint8

const (
	startupDeferProceed startupDeferDecision = iota
	startupDeferWait
	startupDeferReadFailed
)

const (
	startupStateUnknown        = "unknown"
	startupStateAcquiring      = "acquiring"
	openFlow15Protocol         = "OpenFlow15"
	startupRebindExpiredReason = "OVS startup rebind deadline expired"
)

func isPendingAcquisition(acquisition string) bool {
	return acquisition == "" ||
		acquisition == startupStateUnknown ||
		acquisition == startupStateAcquiring
}

func isPendingObservation(observation string) bool {
	return observation == "" || observation == startupStateUnknown
}

func isUnhealthyGated(
	condition *ovsconfig.Condition,
	health map[string]wanstate.MemberHealth,
) bool {
	if condition == nil || condition.HealthyConnection == "" {
		return false
	}

	return conditionVerdict(condition, health) == wanstate.HealthUnhealthy
}

func hasPendingStartupPlaceholders(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	now time.Time,
) bool {
	if rules == nil {
		return false
	}

	values := leaseValues{
		connections:    snapshot.Connections,
		now:            now,
		lookupLocalMAC: nil,
	}

	return flowsHavePendingPlaceholder(rules, values, snapshot, leases) ||
		groupsHavePendingPlaceholder(rules, values, snapshot, leases)
}

func flowsHavePendingPlaceholder(
	rules *ovsconfig.OpenFlowConfig,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	for _, flow := range rules.Flows {
		if isUnhealthyGated(flow.Condition, snapshot.Health) {
			continue
		}

		if flow.ForEachRoute != nil && len(snapshot.LearnedRoutes) == 0 {
			continue
		}

		if mappingPendingDelegation(rules.Mappings, flow.Connection, values, snapshot, leases) {
			return true
		}

		if matchHasPendingPlaceholder(flow.Match, values, snapshot, leases) {
			return true
		}

		if actionsHavePendingPlaceholder(flow.Actions, values, snapshot, leases) {
			return true
		}
	}

	return false
}

func groupsHavePendingPlaceholder(
	rules *ovsconfig.OpenFlowConfig,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	for _, group := range rules.Groups {
		for _, bucket := range group.Buckets {
			if isUnhealthyGated(bucket.Condition, snapshot.Health) {
				continue
			}

			if mappingPendingDelegation(
				rules.Mappings,
				bucket.Connection,
				values,
				snapshot,
				leases,
			) {
				return true
			}

			if actionsHavePendingPlaceholder(bucket.Actions, values, snapshot, leases) {
				return true
			}
		}
	}

	return false
}

func mappingPendingDelegation(
	mappings map[string]config.NPTv6Translation,
	connectionID string,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	mapping, exists := mappings[connectionID]
	if !exists || mapping.ExternalSource != config.PrefixDelegated {
		return false
	}

	return isPlaceholderPending(ipv6Delegation, connectionID, values, snapshot, leases)
}

func matchHasPendingPlaceholder(
	match *ovsconfig.Match,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	pending := false
	forEachMatchString(
		match,
		func(value string) {
			if textHasPendingPlaceholder(value, values, snapshot, leases) {
				pending = true
			}
		},
	)

	return pending
}

func actionsHavePendingPlaceholder(
	actions []ovsconfig.Action,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	pending := false
	forEachActionString(
		actions,
		func(value string) {
			if textHasPendingPlaceholder(value, values, snapshot, leases) {
				pending = true
			}
		},
	)

	return pending
}

func textHasPendingPlaceholder(
	text string,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	for {
		_, rest, found := strings.Cut(text, "${")
		if !found {
			return false
		}

		ref, after, closed := strings.Cut(rest, "}")
		if !closed {
			return false
		}

		kind, connectionID, ok := strings.Cut(ref, ":")
		if ok && connectionID != "" &&
			isPlaceholderPending(leaseKind(kind), connectionID, values, snapshot, leases) {
			return true
		}

		text = after
	}
}

func isPlaceholderPending(
	kind leaseKind,
	connectionID string,
	_ leaseValues,
	_ wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	resolved := leases[connectionID]

	switch kind {
	case ipv4Lease:
		return resolved.ipv4.state == LiveValuePending
	case ipv6Delegation:
		return resolved.ipv6PD.state == LiveValuePending
	case ipv4NextHopMAC:
		return resolved.ipv4NHMAC.state == LiveValuePending
	case ipv6NextHopMAC:
		return resolved.ipv6NHMAC.state == LiveValuePending
	case localMAC:
		return resolved.localMAC.state == LiveValuePending
	default:
		return false
	}
}

// ReadPreservedSwitch inspects OVSDB and OpenFlow
// to report whether managed flows survived restart.
//
// Callstack: start > bgp > [OVS check] > OVS
//
// Called by:
//
//	ovs.Dataplane.PreservedForwarding (ovs.go)
//
// Calls:
//   - readOVSPreservedSwitch (startup_rebind.go)
//
// What it does:
//  1. Queries the configured bridge without
//     creating or modifying OVS state.
//  2. Returns true only when the bridge already
//     exists and contains managed mwan flows.
//
// Example:
//
//	After mwan-daemon restarts while ovs-vswitchd
//	kept br0 flows, returns true.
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

	queryCtx, cancel := startUpdateTimeout(ctx, timeout)
	defer cancel()

	database, releaseDB, err := openSetupDatabase(queryCtx, settings.Socket)
	if err != nil {
		return false, err
	}

	defer releaseDB()

	stopClose := closeOnContextDone(queryCtx, database)
	defer stopClose()

	snapshot, err := snapshotBridgePorts(queryCtx, database, settings)
	if err != nil {
		return false, err
	}

	if snapshot.createdBridge || snapshot.changed || snapshot.bridge.DatapathID == nil ||
		!slices.Contains(snapshot.bridge.Protocols, openFlow15Protocol) {
		return false, nil
	}

	preserved := false
	err = withSwitch(
		queryCtx,
		settings.OpenFlow.Socket,
		*snapshot.bridge.DatapathID,
		func(conn net.Conn, _ *installedEntries) error {
			flows, readErr := readManagedFlows(queryCtx, conn)
			if readErr != nil {
				return readErr
			}

			preserved = switchPreservesManagedConfig(flows, settings.OpenFlow)

			return nil
		},
	)
	if err != nil {
		return false, err
	}

	return preserved, nil
}

func switchPreservesManagedConfig(
	flows map[flowIdentity]flowContents,
	openFlow *ovsconfig.OpenFlowConfig,
) bool {
	installedCookies := make(map[uint64]struct{}, len(flows))
	for _, entry := range flows {
		if entry.cookie&mwanFlowMask == mwanFlowCookie {
			installedCookies[entry.cookie] = struct{}{}
		}
	}

	if len(installedCookies) == 0 {
		return false
	}

	if openFlow == nil {
		return true
	}

	for _, flow := range openFlow.Flows {
		if flow.Condition != nil || flow.ForEachRoute != nil || flow.Connection != "" {
			continue
		}

		if flowHasAnyPlaceholder(flow) {
			continue
		}

		if _, ok := installedCookies[flow.Cookie()]; !ok {
			return false
		}
	}

	return true
}

func flowHasAnyPlaceholder(flow ovsconfig.Flow) bool {
	found := false
	check := func(text *string) error {
		if text != nil && strings.Contains(*text, "${") {
			found = true
		}

		return nil
	}

	_ = visitMatchPlaceholderStrings(flow.Match, check)
	if found {
		return true
	}

	_ = visitActionPlaceholderStrings(flow.Actions, check)

	return found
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
