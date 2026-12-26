package ovs

// Tunnel neighbor tracking triggers an OpenFlow table-0 refresh only for
// configurations that include a tunnel port, and only when a tunnel peer
// hardware address changes or is learned again. Linux kernel OVS receives
// netlink neighbor events, while hardware-offloaded DOCA ports read OVS
// tunnel neighbor state from ovs-vswitchd via ovsreport.
//
// Example:
//
//	ovs-vswitchd tnl/neigh/show reports 192.0.2.1 with MAC 02:00:00:00:00:99
//	after 192.0.2.1 was absent -> worker refreshes table 0 once

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsreport"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	ovsPIDFileName             = "ovs-vswitchd.pid"
	ovsTunnelFlowToken         = "flow"
	neighborEventBufferSize    = 64
	neighborChangedReason      = "tunnel neighbor changed"
	defaultTunnelControlExpiry = 5 * time.Second
)

var errTunnelControlPID = errors.New("invalid ovs-vswitchd PID")

type subscribeNeighFunc func(
	ch chan<- netlink.NeighUpdate,
	done <-chan struct{},
	options netlink.NeighSubscribeOptions,
) error

type neighborEvent struct {
	msgType uint16
	ip      netip.Addr
	mac     string
	state   int
}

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
	if t.lastMAC == nil {
		t.lastMAC = make(map[netip.Addr]string)
	}

	if !hasTunnels {
		clear(t.lastMAC)

		return
	}

	if !watchAll {
		for ip := range t.lastMAC {
			if _, ok := targets[ip]; !ok {
				delete(t.lastMAC, ip)
			}
		}
	}
}

func (t *neighborTracker) matches(addr netip.Addr) bool {
	if !t.hasTunnels || !addr.IsValid() {
		return false
	}

	if t.watchAll {
		return true
	}

	_, ok := t.targets[addr]

	return ok
}

// handleEvent updates cached neighbor hardware addresses and reports whether
// the caller should trigger an OpenFlow table-0 refresh.
func (t *neighborTracker) handleEvent(event neighborEvent) bool {
	addr := event.ip.Unmap().WithZone("")
	if !t.matches(addr) {
		return false
	}

	if t.lastMAC == nil {
		t.lastMAC = make(map[netip.Addr]string)
	}

	switch event.msgType {
	case unix.RTM_DELNEIGH:
		delete(t.lastMAC, addr)

		return false
	case unix.RTM_NEWNEIGH:
		if event.state&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE) != 0 {
			delete(t.lastMAC, addr)

			return false
		}

		if event.mac == "" || !netif.IsResolvedNeighborState(event.state) {
			return false
		}

		previous, known := t.lastMAC[addr]
		if known && previous == event.mac {
			return false
		}

		t.lastMAC[addr] = event.mac

		return true
	default:
		return false
	}
}

func neighUpdateToEvent(update netlink.NeighUpdate) (neighborEvent, bool) {
	var zero neighborEvent

	if update.Family != unix.AF_INET && update.Family != unix.AF_INET6 {
		return zero, false
	}

	if update.Type != unix.RTM_NEWNEIGH && update.Type != unix.RTM_DELNEIGH {
		return zero, false
	}

	addr, ok := netip.AddrFromSlice(update.IP)
	if !ok {
		return zero, false
	}

	mac := ""
	if len(update.HardwareAddr) > 0 {
		mac = strings.ToLower(update.HardwareAddr.String())
	}

	return neighborEvent{
		msgType: update.Type,
		ip:      addr.Unmap().WithZone(""),
		mac:     mac,
		state:   update.State,
	}, true
}

type ovsTunnelPortType string

const (
	tunnelPortVXLAN    ovsTunnelPortType = "vxlan"
	tunnelPortGeneve   ovsTunnelPortType = "geneve"
	tunnelPortGRE      ovsTunnelPortType = "gre"
	tunnelPortERSPAN   ovsTunnelPortType = "erspan"
	tunnelPortIP6GRE   ovsTunnelPortType = "ip6gre"
	tunnelPortIP6ERSP  ovsTunnelPortType = "ip6erspan"
	tunnelPortSTT      ovsTunnelPortType = "stt"
	tunnelPortBareUDP  ovsTunnelPortType = "bareudp"
	tunnelPortGTPU     ovsTunnelPortType = "gtpu"
	tunnelPortVXLANGPE ovsTunnelPortType = "vxlan-gpe"
	tunnelPortSRv6     ovsTunnelPortType = "srv6"
)

func isTunnelPortType(portType string) bool {
	switch ovsTunnelPortType(portType) {
	case tunnelPortVXLAN, tunnelPortGeneve, tunnelPortGRE, tunnelPortERSPAN,
		tunnelPortIP6GRE, tunnelPortIP6ERSP, tunnelPortSTT, tunnelPortBareUDP,
		tunnelPortGTPU, tunnelPortVXLANGPE, tunnelPortSRv6:
		return true
	default:
		return false
	}
}

func configuredNeighborTargets(
	ports []ovsconfig.Port,
	snapshot wanstate.Snapshot,
) (bool, map[netip.Addr]struct{}, bool) {
	targets := make(map[netip.Addr]struct{})
	hasTunnels := false
	watchAll := false

	for _, port := range ports {
		options := optionMap(port.Options)
		remoteIP, hasRemoteIP := options["remote_ip"]
		if !hasRemoteIP && !isTunnelPortType(port.Type) {
			continue
		}

		hasTunnels = true
		if !hasRemoteIP || remoteIP == "" || remoteIP == ovsTunnelFlowToken {
			watchAll = true

			continue
		}

		addr, err := netip.ParseAddr(remoteIP)
		if err != nil {
			watchAll = true

			continue
		}

		cleaned := addr.Unmap().WithZone("")
		if cleaned.IsUnspecified() {
			watchAll = true

			continue
		}

		targets[cleaned] = struct{}{}
	}

	if !hasTunnels {
		return false, nil, false
	}

	for _, conn := range snapshot.Connections {
		addFamilyGatewayTargets(targets, conn.IPv4, true)
		addFamilyGatewayTargets(targets, conn.IPv6, false)
	}

	return true, targets, watchAll
}

func addFamilyGatewayTargets(
	targets map[netip.Addr]struct{},
	family wanstate.FamilyState,
	wantIPv4 bool,
) {
	if gw, ok := validNextHopAddr(family.ConfiguredGateway, wantIPv4); ok {
		targets[gw] = struct{}{}
	}

	for _, route := range family.Routes {
		if !isDefaultObservedRoute(route) {
			continue
		}

		for _, gw := range observedRouteGateways(route, wantIPv4) {
			targets[gw] = struct{}{}
		}
	}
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

		m.runNeighborWatcher(ctx, done, updates)
	}()
}

func (m *module) runNeighborWatcher(
	ctx context.Context,
	done chan struct{},
	updates <-chan netlink.NeighUpdate,
) {
	defer close(done)
	defer func() {
		if recovered := recover(); recovered != nil && m.Log != nil {
			m.Log.ErrorContext(ctx, "OVS neighbor watcher panicked", "err", fmt.Sprint(recovered))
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

			event, valid := neighUpdateToEvent(update)
			if !valid {
				continue
			}

			m.handleNeighborEvent(event)
		}
	}
}

func (m *module) handleNeighborEvent(event neighborEvent) {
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

func waitNeighborWatcherStop(
	cancel context.CancelFunc,
	stop chan struct{},
	done chan struct{},
) {
	if stop != nil {
		close(stop)
	}

	if cancel != nil {
		cancel()
	}

	if done != nil {
		<-done
	}
}

// ControlSocketPath resolves the ovs-vswitchd appctl Unix socket path during
// runtime diagnostics and tests.
//
// It reads ovs-vswitchd.pid beside the configured OpenFlow socket (or OVSDB
// socket when OpenFlow.Socket is empty), verifies the PID is a positive
// integer, and returns the matching .ctl socket path. It returns an error if
// the PID file is unreadable or does not contain a valid positive PID.
//
// For example, when ovs-vswitchd runs with PID 412 under /run/openvswitch:
//
//	reads /run/openvswitch/ovs-vswitchd.pid containing "412"
//	returns /run/openvswitch/ovs-vswitchd.412.ctl for appctl commands
func ControlSocketPath(ctx context.Context, settings ovsconfig.Config) (string, error) {
	socketSpec := settings.Socket
	if settings.OpenFlow != nil && settings.OpenFlow.Socket != "" {
		socketSpec = settings.OpenFlow.Socket
	}

	dir := filepath.Dir(strings.TrimPrefix(socketSpec, "unix:"))
	pidPath := filepath.Join(dir, ovsPIDFileName)

	rawPID, err := os.ReadFile(pidPath)
	if err != nil {
		slog.ErrorContext(ctx, "OVS PID file read failed", "path", pidPath, "err", err)

		return "", fmt.Errorf("read %s: %w", pidPath, err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || pid <= 0 {
		slog.ErrorContext(ctx, "invalid OVS PID", "path", pidPath, "err", errTunnelControlPID)

		return "", fmt.Errorf("%w in %s", errTunnelControlPID, pidPath)
	}

	return filepath.Join(dir, fmt.Sprintf("ovs-vswitchd.%d.ctl", pid)), nil
}

func readOVSTunnelNeighbors(
	ctx context.Context,
	settings ovsconfig.Config,
) (map[netip.Addr]string, error) {
	ctlPath, err := ControlSocketPath(ctx, settings)
	if err != nil {
		return nil, err
	}

	timeout := defaultTunnelControlExpiry
	if settings.TimeoutMillis > 0 {
		timeout = time.Duration(settings.TimeoutMillis) * time.Millisecond
	}

	readCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	entries, err := ovsreport.ReadTunnelNeighbors(readCtx, ctlPath)
	if err != nil {
		slog.WarnContext(ctx, "OVS tunnel neighbor read failed", "socket", ctlPath, "err", err)

		return nil, fmt.Errorf("read OVS tunnel neighbors: %w", err)
	}

	return entries, nil
}

func filterTunnelNeighborEntries(
	entries map[netip.Addr]string,
	targets map[netip.Addr]struct{},
	watchAll bool,
) map[netip.Addr]string {
	if watchAll {
		return maps.Clone(entries)
	}

	filtered := make(map[netip.Addr]string, len(targets))

	for ip, mac := range entries {
		if _, ok := targets[ip]; ok {
			filtered[ip] = mac
		}
	}

	return filtered
}

func ovsTunnelNeighborsLearned(
	prev map[netip.Addr]string,
	curr map[netip.Addr]string,
) bool {
	for ip, mac := range curr {
		prevMAC, known := prev[ip]
		if !known || prevMAC != mac {
			return true
		}
	}

	return false
}
