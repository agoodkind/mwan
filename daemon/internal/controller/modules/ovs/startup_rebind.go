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
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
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

	return health[condition.HealthyConnection].Verdict == wanstate.HealthUnhealthy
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

	values := leaseValues{connections: snapshot.Connections, now: now}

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
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	conn, exists := snapshot.Connections[connectionID]
	resolved := leases[connectionID]

	switch kind {
	case ipv4Lease:
		if resolved.ipv4.status == leaseResolutionValid {
			return false
		}

		return !exists || isPendingAcquisition(conn.IPv4.Acquisition)
	case ipv6Delegation:
		if resolved.ipv6PD.status == leaseResolutionValid {
			return false
		}

		return !exists || isPendingAcquisition(conn.IPv6.Acquisition)
	case ipv4NextHopMAC:
		if resolved.ipv4NHMAC.status == leaseResolutionValid {
			return false
		}

		if !exists || isPendingObservation(conn.Observation) ||
			isPendingAcquisition(conn.IPv4.Acquisition) {
			return true
		}

		gateway, err := values.nextHopGateway(ipv4NextHopMAC, connectionID)

		return err == nil && gateway.IsValid()
	case ipv6NextHopMAC:
		if resolved.ipv6NHMAC.status == leaseResolutionValid {
			return false
		}

		if !exists || isPendingObservation(conn.Observation) ||
			isPendingAcquisition(conn.IPv6.Acquisition) {
			return true
		}

		gateway, err := values.nextHopGateway(ipv6NextHopMAC, connectionID)

		return err == nil && gateway.IsValid()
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

			for _, entry := range flows {
				if entry.cookie&mwanFlowMask == mwanFlowCookie {
					preserved = true

					break
				}
			}

			return nil
		},
	)
	if err != nil {
		return false, err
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
}

func (m *module) completeStartupRebindLocked() {
	m.stopStartupRetryTimerLocked()
	m.startupDeadline = time.Time{}
	m.startupSetupRan = true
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

func (m *module) shouldDeferStartupApply(
	ctx context.Context,
	req reconcileRequest,
	previouslyApplied bool,
) bool {
	if previouslyApplied || !req.startupPending || req.startupDeadline.IsZero() {
		return false
	}

	if !time.Now().Before(req.startupDeadline) {
		return false
	}

	m.Lock()
	reader := m.readPreservedSwitch
	m.Unlock()

	if reader == nil {
		reader = readOVSPreservedSwitch
	}

	preserved, err := reader(ctx, req.settings)
	if err != nil {
		slog.DebugContext(
			ctx,
			"OVS startup preservation check failed; continuing normal setup",
			"bridge",
			req.settings.Bridge,
			"err",
			err,
		)

		return false
	}

	if preserved {
		slog.InfoContext(
			ctx,
			"Deferring partial OVS startup bundle while switch preserves managed rules",
			"bridge",
			req.settings.Bridge,
			"deadline",
			req.startupDeadline,
		)
	}

	return preserved
}
