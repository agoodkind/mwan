package ovs

// Local interface hardware address resolution binds ${local-mac:<connection-id>}
// on OpenFlow set-eth-src actions to the live Linux hardware address of the
// connection's interface. When the interface does not exist yet or reports an
// empty or all-zero MAC address, the rule enters LiveValuePending so previously
// installed rules stay active until a link-change netlink event supplies a
// usable hardware address.
//
// Example:
//
//	connection "wan-a" on interface "wan0" with MAC 02:00:00:00:00:11
//	-> ${local-mac:wan-a} binds to 02:00:00:00:00:11

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const localMAC leaseKind = "local-mac"

const (
	ethernetMACLen        = 6
	linkEventBufferSize   = 64
	localMACChangedReason = "local interface hardware address changed"
)

var errLocalMACMissing = errors.New("connection lacks a resolved local hardware address")

type lookupLocalMACFunc func(ifaceName string) (net.HardwareAddr, error)

type subscribeLinkFunc func(
	ch chan<- netlink.LinkUpdate,
	done <-chan struct{},
	options netlink.LinkSubscribeOptions,
) error

type linkMACEvent struct {
	msgType   uint16
	ifaceName string
	mac       string
}

type linkMACTracker struct {
	hasTargets bool
	watchAll   bool
	targets    map[string]struct{}
	lastMAC    map[string]string
}

func lookupLinuxLocalMAC(ifaceName string) (net.HardwareAddr, error) {
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		slog.Warn("Local interface lookup failed", "iface", ifaceName, "err", err)

		return nil, fmt.Errorf("lookup link %q: %w", ifaceName, err)
	}

	attrs := link.Attrs()
	if attrs == nil {
		return nil, errLocalMACMissing
	}

	return bytes.Clone(attrs.HardwareAddr), nil
}

func isUsableHardwareAddr(mac net.HardwareAddr) bool {
	if len(mac) != ethernetMACLen {
		return false
	}

	for _, octet := range mac {
		if octet != 0 {
			return true
		}
	}

	return false
}

func connectionInterfaceName(conn wanstate.ConnectionState) string {
	if conn.ActualName != "" {
		return conn.ActualName
	}

	return conn.ConfiguredName
}

func (v leaseValues) localMAC(connectionID string) (string, error) {
	reference := string(localMAC) + ":" + connectionID

	conn, exists := v.connections[connectionID]
	if !exists {
		return "", unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     "",
			state:      LiveValuePending,
			omitReason: OmitReasonNoLocalMAC,
			reason:     errLocalMACMissing,
		}
	}

	ifaceName := connectionInterfaceName(conn)
	if ifaceName == "" {
		return "", unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     "",
			state:      LiveValuePending,
			omitReason: OmitReasonNoLocalMAC,
			reason:     errLocalMACMissing,
		}
	}

	lookup := v.lookupLocalMAC
	if lookup == nil {
		lookup = lookupLinuxLocalMAC
	}

	hwAddr, err := lookup(ifaceName)
	if err != nil || !isUsableHardwareAddr(hwAddr) {
		return "", unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     "",
			state:      LiveValuePending,
			omitReason: OmitReasonNoLocalMAC,
			reason:     errLocalMACMissing,
		}
	}

	return strings.ToLower(hwAddr.String()), nil
}

func (v leaseValues) resolveLocalMACState(connectionID string) resolvedMAC {
	mac, err := v.localMAC(connectionID)
	if err == nil {
		return resolvedMAC{state: LiveValueKnown, ambiguous: false, mac: mac}
	}

	if unavailable, ok := errors.AsType[unavailableLeaseError](err); ok {
		return resolvedMAC{
			state:     unavailable.state,
			ambiguous: false,
			mac:       "",
		}
	}

	return resolvedMAC{
		state:     LiveValuePending,
		ambiguous: false,
		mac:       "",
	}
}

func referencedLocalMACPlaceholders(rules *ovsconfig.OpenFlowConfig) map[string]struct{} {
	if rules == nil {
		return nil
	}

	needed := make(map[string]struct{})
	collectText := func(text string) {
		for {
			_, rest, found := strings.Cut(text, "${")
			if !found {
				return
			}

			ref, after, closed := strings.Cut(rest, "}")
			if !closed {
				return
			}

			kind, connectionID, ok := strings.Cut(ref, ":")
			if ok && connectionID != "" && leaseKind(kind) == localMAC {
				needed[connectionID] = struct{}{}
			}

			text = after
		}
	}

	for index := range rules.Flows {
		forEachActionString(rules.Flows[index].Actions, collectText)
	}

	for groupIndex := range rules.Groups {
		for bucketIndex := range rules.Groups[groupIndex].Buckets {
			forEachActionString(rules.Groups[groupIndex].Buckets[bucketIndex].Actions, collectText)
		}
	}

	return needed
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
	if t.lastMAC == nil {
		t.lastMAC = make(map[string]string)
	}

	if !hasTargets {
		clear(t.lastMAC)

		return
	}

	if !watchAll {
		for iface := range t.lastMAC {
			if _, ok := targets[iface]; !ok {
				delete(t.lastMAC, iface)
			}
		}
	}

	for iface, mac := range initialMACs {
		if _, known := t.lastMAC[iface]; !known && mac != "" {
			t.lastMAC[iface] = mac
		}
	}
}

func (t *linkMACTracker) matches(ifaceName string) bool {
	if !t.hasTargets || ifaceName == "" {
		return false
	}

	if t.watchAll {
		return true
	}

	_, ok := t.targets[ifaceName]

	return ok
}

func (t *linkMACTracker) handleEvent(event linkMACEvent) bool {
	if !t.matches(event.ifaceName) {
		return false
	}

	if t.lastMAC == nil {
		t.lastMAC = make(map[string]string)
	}

	switch event.msgType {
	case unix.RTM_DELLINK:
		delete(t.lastMAC, event.ifaceName)

		return false
	case unix.RTM_NEWLINK:
		if event.mac == "" {
			delete(t.lastMAC, event.ifaceName)

			return false
		}

		previous, known := t.lastMAC[event.ifaceName]
		if known && previous == event.mac {
			return false
		}

		t.lastMAC[event.ifaceName] = event.mac

		return true
	default:
		return false
	}
}

func linkUpdateToEvent(update netlink.LinkUpdate) (linkMACEvent, bool) {
	var zero linkMACEvent

	if update.Header.Type != unix.RTM_NEWLINK && update.Header.Type != unix.RTM_DELLINK {
		return zero, false
	}

	attrs := update.Attrs()
	if attrs == nil || attrs.Name == "" {
		return zero, false
	}

	mac := ""
	if isUsableHardwareAddr(attrs.HardwareAddr) {
		mac = strings.ToLower(attrs.HardwareAddr.String())
	}

	return linkMACEvent{
		msgType:   update.Header.Type,
		ifaceName: attrs.Name,
		mac:       mac,
	}, true
}

func configuredLinkMACTargets(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) (bool, map[string]struct{}, bool, map[string]string) {
	referenced := referencedLocalMACPlaceholders(rules)
	if len(referenced) == 0 {
		return false, nil, false, nil
	}

	targets := make(map[string]struct{}, len(referenced))
	initialMACs := make(map[string]string, len(referenced))
	watchAll := false

	for connectionID := range referenced {
		conn, exists := snapshot.Connections[connectionID]
		if !exists {
			watchAll = true

			continue
		}

		ifaceName := connectionInterfaceName(conn)
		if ifaceName == "" {
			watchAll = true

			continue
		}

		targets[ifaceName] = struct{}{}
		if resolved := leases[connectionID].localMAC; resolved.state == LiveValueKnown &&
			resolved.mac != "" {
			initialMACs[ifaceName] = resolved.mac
		}
	}

	return true, targets, watchAll, initialMACs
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
		defer func() {
			if recovered := recover(); recovered != nil && m.Log != nil {
				m.Log.ErrorContext(ctx, "OVS link watcher panicked", "err", fmt.Sprint(recovered))
			}
		}()

		m.runLinkWatcher(ctx, done, updates)
	}()
}

func (m *module) runLinkWatcher(
	ctx context.Context,
	done chan struct{},
	updates <-chan netlink.LinkUpdate,
) {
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

			event, valid := linkUpdateToEvent(update)
			if !valid {
				continue
			}

			m.handleLinkMACEvent(event)
		}
	}
}

func (m *module) handleLinkMACEvent(event linkMACEvent) {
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
