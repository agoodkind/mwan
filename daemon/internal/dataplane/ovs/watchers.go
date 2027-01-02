package ovs

// Netlink neighbor and link watchers plus neighbor probe scheduling for the
// OVS controller module.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	ovscore "goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

const (
	ovsRouteConflictAlertKind = "ovs_route_conflict"
	localMACChangedReason     = "local interface hardware address changed"
	neighborChangedReason     = "tunnel neighbor changed"
	neighborEventBufferSize   = 64
	linkEventBufferSize       = 64
)

type subscribeNeighFunc func(
	ch chan<- netlink.NeighUpdate,
	done <-chan struct{},
	options netlink.NeighSubscribeOptions,
) error

type neighborTracker struct {
	hasTunnels bool
	watchAll   bool
	targets    map[netip.Addr]struct{}
	lastMAC    map[netip.Addr]string
}

func (t *neighborTracker) configure(
	hasTunnels bool,
	targets map[netip.Addr]struct{},
	watchAll bool,
) {
	t.hasTunnels = hasTunnels
	t.watchAll = watchAll
	t.targets = targets
	if !hasTunnels {
		t.lastMAC = nil
	}
}

func (t *neighborTracker) handleEvent(event nlbackend.NeighborUpdateEvent) bool {
	if !t.hasTunnels || !event.IP.IsValid() {
		return false
	}

	if !t.watchAll {
		if _, ok := t.targets[event.IP]; !ok {
			return false
		}
	}

	if t.lastMAC == nil {
		t.lastMAC = make(map[netip.Addr]string)
	}

	prev, had := t.lastMAC[event.IP]
	if event.MAC == "" {
		delete(t.lastMAC, event.IP)

		return false
	}

	if had && prev == event.MAC {
		return false
	}

	t.lastMAC[event.IP] = event.MAC

	return true
}

type linkMACTracker struct {
	hasTargets bool
	watchAll   bool
	targets    map[string]struct{}
	lastMAC    map[string]string
}

func (t *linkMACTracker) configure(
	hasTargets bool,
	targets map[string]struct{},
	watchAll bool,
	initialMACs map[string]string,
) {
	t.hasTargets = hasTargets
	t.watchAll = watchAll
	t.targets = targets
	if !hasTargets {
		t.lastMAC = nil

		return
	}

	if t.lastMAC == nil {
		t.lastMAC = make(map[string]string, len(initialMACs))
	}

	maps.Copy(t.lastMAC, initialMACs)
}

func (t *linkMACTracker) handleEvent(event nlbackend.LinkMACEvent) bool {
	if !t.hasTargets || event.IfaceName == "" {
		return false
	}

	if !t.watchAll {
		if _, ok := t.targets[event.IfaceName]; !ok {
			return false
		}
	}

	if t.lastMAC == nil {
		t.lastMAC = make(map[string]string)
	}

	prev, had := t.lastMAC[event.IfaceName]
	if had && prev == event.MAC {
		return false
	}

	t.lastMAC[event.IfaceName] = event.MAC

	return true
}

func configuredNeighborTargets(
	ports []ovsconfig.Port,
	snapshot wanstate.Snapshot,
) (bool, map[netip.Addr]struct{}, bool) {
	hasTunnels := false
	watchAll := false
	targets := make(map[netip.Addr]struct{})

	for _, port := range ports {
		if !ovscore.IsTunnelPortType(port.Type) {
			continue
		}

		hasTunnels = true
		raw := ""

		for _, opt := range port.Options {
			if opt.Name == "remote_ip" {
				raw = strings.TrimSpace(opt.Value)

				break
			}
		}

		if raw == "" || raw == "flow" {
			watchAll = true

			continue
		}

		if addr, err := netip.ParseAddr(raw); err == nil {
			targets[addr.Unmap()] = struct{}{}
		}
	}

	_ = snapshot

	return hasTunnels, targets, watchAll
}

func configuredLinkMACTargets(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) (bool, map[string]struct{}, bool, map[string]string) {
	needed := referencedLocalMACPlaceholders(rules)
	if len(needed) == 0 {
		return false, nil, false, nil
	}

	targets := make(map[string]struct{}, len(needed))
	initialMACs := make(map[string]string, len(needed))
	watchAll := false

	for connID := range needed {
		conn, found := snapshot.Connections[connID]
		name := conn.ActualName
		if name == "" {
			name = conn.ConfiguredName
		}

		if !found || name == "" {
			watchAll = true

			continue
		}

		targets[name] = struct{}{}
		_ = leases
	}

	return true, targets, watchAll, initialMACs
}

func (m *module) configureNeighborWatcher(
	parent context.Context,
	settings ovsconfig.Config,
	snapshot wanstate.Snapshot,
) {
	hasTunnels, targets, watchAll := configuredNeighborTargets(settings.Ports, snapshot)

	m.Lock()
	m.neighborTracker.configure(hasTunnels, targets, watchAll)
	if !hasTunnels {
		cancel, stop, done := m.detachNeighborWatcherLocked()
		m.Unlock()
		waitNeighborWatcherStop(cancel, stop, done)

		return
	}

	if m.neighborDone != nil {
		select {
		case <-m.neighborDone:
			m.neighborCancel = nil
			m.neighborStop = nil
			m.neighborDone = nil
		default:
			m.Unlock()

			return
		}
	}

	subscribe := m.subscribeNeigh
	m.Unlock()

	if subscribe == nil {
		subscribe = netlink.NeighSubscribeWithOptions
	}

	ctx, cancel := context.WithCancel(parent)
	stop := make(chan struct{})
	done := make(chan struct{})
	updates := make(chan netlink.NeighUpdate, neighborEventBufferSize)

	err := subscribe(
		updates,
		stop,
		netlink.NeighSubscribeOptions{
			ErrorCallback: func(subErr error) {
				if ctx.Err() != nil {
					return
				}

				slog.WarnContext(ctx, "OVS neighbor netlink subscription error", "err", subErr)
			},
		},
	)
	if err != nil {
		close(stop)
		cancel()
		slog.WarnContext(ctx, "OVS neighbor netlink subscription failed", "err", err)

		return
	}

	m.Lock()
	m.neighborCancel = cancel
	m.neighborStop = stop
	m.neighborDone = done
	m.Unlock()

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil && m.Log != nil {
				m.Log.ErrorContext(
					ctx,
					"OVS neighbor watcher panicked",
					"err",
					fmt.Sprint(recovered),
				)
			}
		}()

		for {
			select {
			case <-ctx.Done():
				return
			case update, ok := <-updates:
				if !ok {
					return
				}

				event, valid := nlbackend.NeighUpdateToEvent(update)
				if !valid {
					continue
				}

				m.handleNeighborEvent(event)
			}
		}
	}()
}

func (m *module) handleNeighborEvent(event nlbackend.NeighborUpdateEvent) {
	m.Lock()
	changed := m.neighborTracker.handleEvent(event)
	if changed {
		m.neighborRefreshSeq++
	}

	m.Unlock()

	if changed && m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile(neighborChangedReason)
	}
}

func (m *module) detachNeighborWatcherLocked() (context.CancelFunc, chan struct{}, chan struct{}) {
	cancel := m.neighborCancel
	stop := m.neighborStop
	done := m.neighborDone
	m.neighborCancel = nil
	m.neighborStop = nil
	m.neighborDone = nil

	return cancel, stop, done
}

func (m *module) stopNeighborWatcher() {
	m.Lock()
	cancel, stop, done := m.detachNeighborWatcherLocked()
	m.Unlock()

	waitNeighborWatcherStop(cancel, stop, done)
}

func (m *module) configureLinkWatcher(
	parent context.Context,
	settings ovsconfig.Config,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) {
	hasTargets, targets, watchAll, initialMACs := configuredLinkMACTargets(
		settings.OpenFlow,
		snapshot,
		leases,
	)

	m.Lock()
	m.linkMACTracker.configure(hasTargets, targets, watchAll, initialMACs)
	if !hasTargets {
		cancel, stop, done := m.detachLinkWatcherLocked()
		m.Unlock()
		waitNeighborWatcherStop(cancel, stop, done)

		return
	}

	if m.linkDone != nil {
		select {
		case <-m.linkDone:
			m.linkCancel = nil
			m.linkStop = nil
			m.linkDone = nil
		default:
			m.Unlock()

			return
		}
	}

	subscribe := m.subscribeLink
	m.Unlock()

	if subscribe == nil {
		subscribe = netlink.LinkSubscribeWithOptions
	}

	ctx, cancel := context.WithCancel(parent)
	stop := make(chan struct{})
	done := make(chan struct{})
	updates := make(chan netlink.LinkUpdate, linkEventBufferSize)

	err := subscribe(
		updates,
		stop,
		netlink.LinkSubscribeOptions{
			ErrorCallback: func(subErr error) {
				if ctx.Err() != nil {
					return
				}

				slog.WarnContext(ctx, "OVS link netlink subscription error", "err", subErr)
			},
		},
	)
	if err != nil {
		close(stop)
		cancel()
		slog.WarnContext(ctx, "OVS link netlink subscription failed", "err", err)

		return
	}

	m.Lock()
	m.linkCancel = cancel
	m.linkStop = stop
	m.linkDone = done
	m.Unlock()

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil && m.Log != nil {
				m.Log.ErrorContext(ctx, "OVS link watcher panicked", "err", fmt.Sprint(recovered))
			}
		}()

		for {
			select {
			case <-ctx.Done():
				return
			case update, ok := <-updates:
				if !ok {
					return
				}

				event, valid := nlbackend.LinkUpdateToEvent(update)
				if !valid {
					continue
				}

				m.handleLinkMACEvent(event)
			}
		}
	}()
}

func (m *module) handleLinkMACEvent(event nlbackend.LinkMACEvent) {
	m.Lock()
	changed := m.linkMACTracker.handleEvent(event)
	m.Unlock()

	if changed && m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile(localMACChangedReason)
	}
}

func (m *module) detachLinkWatcherLocked() (context.CancelFunc, chan struct{}, chan struct{}) {
	cancel := m.linkCancel
	stop := m.linkStop
	done := m.linkDone
	m.linkCancel = nil
	m.linkStop = nil
	m.linkDone = nil

	return cancel, stop, done
}

func (m *module) stopLinkWatcher() {
	m.Lock()
	cancel, stop, done := m.detachLinkWatcherLocked()
	m.Unlock()

	waitNeighborWatcherStop(cancel, stop, done)
}

func waitNeighborWatcherStop(
	cancel context.CancelFunc,
	stop chan struct{},
	done chan struct{},
) {
	if cancel != nil {
		cancel()
	}

	if stop != nil {
		close(stop)
	}

	if done != nil {
		<-done
	}
}

type neighborProbeTarget struct {
	key       neighborProbeKey
	ifaceName string
}

func (m *module) triggerMissingNeighborProbes(
	ctx context.Context,
	settings ovsconfig.Config,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	now time.Time,
) {
	needed := ovscore.ReferencedNextHopPlaceholders(settings.OpenFlow)
	if len(needed) == 0 {
		return
	}

	values := ovscore.NewLeaseValues(snapshot.Connections, now)
	var targets []neighborProbeTarget

	m.Lock()
	probe := m.probeNeighbor
	interval := time.Duration(0)
	if m.Env != nil {
		interval = m.Env.ReconcileInterval
	}

	initial, maxWait := ovscore.NeighborProbeBounds(settings, interval)

	for connectionID, want := range needed {
		if want.IPv4() {
			if target, needsProbe := m.planNeighborProbeLocked(
				ctx,
				values,
				snapshot,
				leases,
				connectionID,
				ovscore.IPv4NextHopMAC,
				now,
				initial,
				maxWait,
			); needsProbe {
				targets = append(targets, target)
			}
		}

		if want.IPv6() {
			if target, needsProbe := m.planNeighborProbeLocked(
				ctx,
				values,
				snapshot,
				leases,
				connectionID,
				ovscore.IPv6NextHopMAC,
				now,
				initial,
				maxWait,
			); needsProbe {
				targets = append(targets, target)
			}
		}
	}

	m.Unlock()

	if probe == nil {
		return
	}

	for _, target := range targets {
		if err := probe(ctx, target.ifaceName, target.key.IfIndex, target.key.Target); err != nil {
			slog.DebugContext(
				ctx,
				"OVS next-hop neighbor probe failed",
				"connection",
				target.key.ConnectionID,
				"iface",
				target.ifaceName,
				"target",
				target.key.Target.String(),
				"err",
				err,
			)
		}
	}
}

func (m *module) planNeighborProbeLocked(
	ctx context.Context,
	values ovscore.LeaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	connectionID string,
	kind ovscore.LeaseKind,
	now time.Time,
	initial time.Duration,
	maxWait time.Duration,
) (neighborProbeTarget, bool) {
	var zero neighborProbeTarget

	resolved := leases[connectionID].IPv4NHMAC()
	if kind == ovscore.IPv6NextHopMAC {
		resolved = leases[connectionID].IPv6NHMAC()
	}

	if resolved.State() == LiveValueKnown {
		m.clearNeighborProbeLocked(connectionID, kind)

		return zero, false
	}

	if resolved.Ambiguous() {
		return zero, false
	}

	conn, found := snapshot.Connections[connectionID]
	if !found || conn.LinkState != "up" || conn.IfIndex <= 0 || conn.ActualName == "" {
		return zero, false
	}

	gateway, err := values.NextHopGateway(kind, connectionID)
	if err != nil || !gateway.IsValid() {
		return zero, false
	}

	key := neighborProbeKey{
		ConnectionID: connectionID,
		Kind:         kind,
		IfIndex:      conn.IfIndex,
		Target:       gateway,
	}
	if m.neighborProbes == nil {
		m.neighborProbes = make(map[neighborProbeKey]*neighborProbeState)
	}

	state, exists := m.neighborProbes[key]
	if exists && state.Wait > 0 && now.Sub(state.LastProbe) < state.Wait {
		return zero, false
	}

	var prevWait time.Duration
	if exists {
		prevWait = state.Wait
	}

	m.clearNeighborProbeLocked(connectionID, kind)

	nextWait := ovscore.NextNeighborProbeWait(prevWait, initial, maxWait)
	nextState := &neighborProbeState{
		LastProbe: now,
		Wait:      nextWait,
		RetryStop: nil,
		RetrySeq:  1,
	}
	if exists {
		nextState.RetrySeq = state.RetrySeq + 1
	}

	m.neighborProbes[key] = nextState
	m.scheduleNeighborProbeRetryLocked(ctx, key, nextState)

	return neighborProbeTarget{key: key, ifaceName: conn.ActualName}, true
}

func (m *module) scheduleNeighborProbeRetryLocked(
	ctx context.Context,
	key neighborProbeKey,
	state *neighborProbeState,
) {
	if state.Wait <= 0 || m.Env == nil || m.Env.RequestReconcile == nil || ctx.Err() != nil {
		return
	}

	seq := state.RetrySeq
	state.RetryStop = m.scheduleRetryTimerLocked(
		ctx,
		state.Wait,
		"OVS next-hop neighbor probe timer panicked",
		func() { m.onNeighborProbeRetryTimer(key, seq) },
	)
}

func (m *module) onNeighborProbeRetryTimer(key neighborProbeKey, seq uint64) {
	m.Lock()
	state, exists := m.neighborProbes[key]
	active := exists && state.RetrySeq == seq
	if active {
		state.RetryStop = nil
	}

	m.Unlock()

	if active && m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile("retry next-hop neighbor probe")
	}
}

func (m *module) clearNeighborProbeLocked(connectionID string, kind ovscore.LeaseKind) {
	for existing, state := range m.neighborProbes {
		if existing.ConnectionID == connectionID && existing.Kind == kind {
			if state != nil && state.RetryStop != nil {
				state.RetryStop()
				state.RetryStop = nil
			}

			delete(m.neighborProbes, existing)
		}
	}
}

func (m *module) triggerMissingRouteNeighborProbes(
	ctx context.Context,
	settings ovsconfig.Config,
	snapshot wanstate.Snapshot,
	resolved map[netip.Addr]string,
	now time.Time,
) {
	if !ovscore.HasForEachRouteFlows(settings.OpenFlow) || len(snapshot.LearnedRoutes) == 0 {
		return
	}

	unresolved := make(map[netip.Addr]struct{})

	for _, flow := range settings.OpenFlow.Flows {
		if flow.ForEachRoute == nil ||
			!ovscore.FlowUsesRoutePlaceholder(flow, ovsconfig.PlaceholderRouteNextHopMAC) {
			continue
		}

		for _, route := range snapshot.LearnedRoutes {
			if !ovscore.RouteMatchesForEach(route, flow.ForEachRoute) || !route.NextHop.IsValid() {
				continue
			}

			cleaned := route.NextHop.Unmap().WithZone("")
			if _, found := resolved[cleaned]; !found {
				unresolved[cleaned] = struct{}{}
			}
		}
	}

	if len(unresolved) == 0 {
		return
	}

	var targets []neighborProbeTarget

	m.Lock()
	probe := m.probeNeighbor
	interval := time.Duration(0)
	if m.Env != nil {
		interval = m.Env.ReconcileInterval
	}

	if m.neighborProbes == nil {
		m.neighborProbes = make(map[neighborProbeKey]*neighborProbeState)
	}

	for nextHop := range unresolved {
		connID, ifaceName, ifIndex, found := ovscore.FindRouteNextHopProbeInterface(
			snapshot.Connections,
			nextHop,
		)
		if !found {
			continue
		}

		key := neighborProbeKey{
			ConnectionID: connID,
			Kind:         ovscore.RouteNextHopProbeKind(),
			IfIndex:      ifIndex,
			Target:       nextHop,
		}
		if state, exists := m.neighborProbes[key]; exists && interval > 0 &&
			now.Sub(state.LastProbe) < interval {
			continue
		}

		m.neighborProbes[key] = &neighborProbeState{
			LastProbe: now,
			Wait:      interval,
			RetryStop: nil,
			RetrySeq:  0,
		}
		targets = append(targets, neighborProbeTarget{key: key, ifaceName: ifaceName})
	}

	m.Unlock()

	if probe == nil {
		return
	}

	for _, target := range targets {
		if err := probe(ctx, target.ifaceName, target.key.IfIndex, target.key.Target); err != nil {
			slog.DebugContext(
				ctx,
				"OVS route next-hop neighbor probe failed",
				"connection",
				target.key.ConnectionID,
				"iface",
				target.ifaceName,
				"target",
				target.key.Target.String(),
				"err",
				err,
			)
		}
	}
}

func (m *module) clearAllNeighborProbesLocked() {
	for existing, state := range m.neighborProbes {
		if state != nil && state.RetryStop != nil {
			state.RetryStop()
			state.RetryStop = nil
		}

		delete(m.neighborProbes, existing)
	}
}
