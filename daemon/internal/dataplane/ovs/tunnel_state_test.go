package ovs

// Table-0 refresh tests verify that table-0 refreshes run only for tunnel
// configurations when OVS learns a new or changed tunnel peer hardware
// address, and never on health failures or VLAN-only configurations.
//
// Example:
//
//	ovs-vswitchd tnl/neigh/show learns 192.0.2.1 -> 02:00:00:00:00:99 again
//	-> worker applies setup with refreshTable0=true once

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/health"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

func (h *simulatedOVSHarness) lastRefresh() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.lastRefreshTable0
}

func (h *simulatedOVSHarness) refreshCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.refreshCalls
}

func TestNeighborTrackerFiltersAndDeduplicates(t *testing.T) {
	t.Parallel()

	targetIP := netip.MustParseAddr("192.0.2.1")
	otherIP := netip.MustParseAddr("198.51.100.9")

	var tracker neighborTracker
	tracker.configure(true, map[netip.Addr]struct{}{targetIP: {}}, false)

	// Unrelated IP does not trigger a refresh.
	if tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      otherIP,
		MAC:     "02:00:00:00:00:aa",
		State:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("unrelated neighbor event triggered refresh")
	}

	// Unresolved state does not trigger a refresh.
	if tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "",
		State:   netlink.NUD_INCOMPLETE,
	}) {
		t.Fatal("incomplete neighbor event triggered refresh")
	}

	// First resolved MAC triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "02:00:00:00:00:11",
		State:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("initial resolved neighbor event did not trigger refresh")
	}

	// Identical MAC does not trigger another refresh.
	if tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "02:00:00:00:00:11",
		State:   netlink.NUD_STALE,
	}) {
		t.Fatal("unchanged neighbor MAC triggered refresh")
	}

	// Changed MAC triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "02:00:00:00:00:22",
		State:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("changed neighbor MAC did not trigger refresh")
	}

	// RTM_DELNEIGH clears the cached MAC without triggering an immediate refresh.
	if tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_DELNEIGH,
		IP:      targetIP,
		MAC:     "",
		State:   0,
	}) {
		t.Fatal("neighbor delete triggered refresh")
	}

	// Re-learning the identical MAC after deletion triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "02:00:00:00:00:22",
		State:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("re-learned neighbor MAC after delete did not trigger refresh")
	}

	// NUD_FAILED clears the cached MAC without triggering a refresh.
	if tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "",
		State:   netlink.NUD_FAILED,
	}) {
		t.Fatal("NUD_FAILED neighbor event triggered refresh")
	}

	// Re-learning after NUD_FAILED triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		MsgType: unix.RTM_NEWNEIGH,
		IP:      targetIP,
		MAC:     "02:00:00:00:00:22",
		State:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("re-learned neighbor MAC after NUD_FAILED did not trigger refresh")
	}
}

func TestConfiguredNeighborTargets(t *testing.T) {
	t.Parallel()

	staticPorts := []ovsconfig.Port{
		{
			Name:    "vxlan0",
			Type:    "vxlan",
			Options: []ovsconfig.Option{{Name: "remote_ip", Value: "192.0.2.1"}},
		},
		{
			Name: "p0",
			Type: "internal",
		},
	}

	var emptySnap wanstate.Snapshot
	hasTunnels, targets, watchAll := configuredNeighborTargets(staticPorts, emptySnap)
	if !hasTunnels || watchAll {
		t.Fatalf("got hasTunnels=%v watchAll=%v, want true/false", hasTunnels, watchAll)
	}

	if _, ok := targets[netip.MustParseAddr("192.0.2.1")]; !ok {
		t.Fatalf("targets = %v, missing 192.0.2.1", targets)
	}

	flowPorts := []ovsconfig.Port{
		{
			Name:    "vxlan-flow",
			Type:    "vxlan",
			Options: []ovsconfig.Option{{Name: "remote_ip", Value: "flow"}},
		},
	}
	hasTunnels, _, watchAll = configuredNeighborTargets(flowPorts, emptySnap)
	if !hasTunnels || !watchAll {
		t.Fatalf("flow tunnel got hasTunnels=%v watchAll=%v, want true/true", hasTunnels, watchAll)
	}

	plainPorts := []ovsconfig.Port{{Name: "p0", Type: "internal"}}
	hasTunnels, targets, watchAll = configuredNeighborTargets(plainPorts, emptySnap)
	if hasTunnels || watchAll || len(targets) != 0 {
		t.Fatalf(
			"plain ports got hasTunnels=%v watchAll=%v targets=%v",
			hasTunnels,
			watchAll,
			targets,
		)
	}
}

func TestNeighborWatcherRefreshesAndStopsCleanly(t *testing.T) {
	harness := new(simulatedOVSHarness)
	store := wanstate.New()
	requests := make(chan string, 16)
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

	var mu sync.Mutex
	current := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-tunnel",
		DatapathType:       "netdev",
		Ports: []ovsconfig.Port{
			{
				Name:    "vxlan0",
				Type:    "vxlan",
				Options: []ovsconfig.Option{{Name: "remote_ip", Value: "192.0.2.1"}},
			},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              "/run/openvswitch/br-tunnel.mgmt",
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		mu.Lock()
		defer mu.Unlock()

		return cloneOVSConfig(current), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	updatesReady := make(chan chan<- netlink.NeighUpdate, 1)
	stopObserved := make(chan struct{}, 1)
	mod.subscribeNeigh = func(
		ch chan<- netlink.NeighUpdate,
		done <-chan struct{},
		_ netlink.NeighSubscribeOptions,
	) error {
		updatesReady <- ch
		go func() {
			<-done
			stopObserved <- struct{}{}
		}()

		return nil
	}
	stubConnectedMonitor(mod)
	mod.setup = harness.setup

	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthHealthy},
	})
	env := testOVSEnv(logger, store, 10*time.Second)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	convergeOpenFlow(t, mod, harness, logger, requests, 1, 0, "startup convergence")
	if harness.lastRefresh() {
		t.Fatal("initial startup apply set refreshTable0 = true, want false")
	}

	updates := receiveChannel(t, updatesReady, "neighbor subscription")
	mac, _ := net.ParseMAC("02:00:00:00:00:99")
	updates <- netlink.NeighUpdate{
		Type: unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{
			Family:       unix.AF_INET,
			IP:           net.ParseIP("192.0.2.1"),
			HardwareAddr: mac,
			State:        netlink.NUD_REACHABLE,
		},
	}

	reason := receiveChannel(t, requests, "neighbor reconcile request")
	if reason != neighborChangedReason {
		t.Fatalf("reconcile reason = %q, want %q", reason, neighborChangedReason)
	}

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("neighbor reconcile error = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(t, mod, logger, requests, "neighbor refresh"); err != nil {
		t.Fatalf("neighbor refresh confirm error = %v, want nil", err)
	}

	if !harness.lastRefresh() {
		t.Fatal("neighbor MAC change did not trigger table-0 refresh")
	}

	if err := mod.Shutdown(context.Background(), logger); err != nil {
		t.Fatalf("shutdown error = %v", err)
	}

	select {
	case <-stopObserved:
	case <-time.After(2 * time.Second):
		t.Fatal("neighbor netlink subscription done channel was not closed on shutdown")
	}
}

var errTestHealthProbeFailed = errors.New("test probe failed")

type controlledHealthProber struct {
	pass atomic.Bool
}

func (p *controlledHealthProber) Ping4(
	_ context.Context,
	_ string,
	_ netip.Addr,
	_ time.Duration,
) (time.Duration, error) {
	if p.pass.Load() {
		return time.Millisecond, nil
	}

	return 0, errTestHealthProbeFailed
}

func (p *controlledHealthProber) Ping6(
	_ context.Context,
	_ string,
	_ netip.Addr,
	_ time.Duration,
) (time.Duration, error) {
	if p.pass.Load() {
		return time.Millisecond, nil
	}

	return 0, errTestHealthProbeFailed
}

func (*controlledHealthProber) HTTPCheck4(
	_ context.Context,
	_ string,
	_ string,
	_ time.Duration,
) (int, error) {
	return 0, errTestHealthProbeFailed
}

func (*controlledHealthProber) HTTPCheck6(
	_ context.Context,
	_ string,
	_ string,
	_ time.Duration,
) (int, error) {
	return 0, errTestHealthProbeFailed
}

func (*controlledHealthProber) ReadLink(_ string) health.LinkSnapshot {
	return health.LinkSnapshot{
		Exists: true,
		Up:     true,
		Addrs: []health.LinkAddr{
			{IP: netip.MustParseAddr("192.0.2.10")},
			{IP: netip.MustParseAddr("fe80::1")},
		},
	}
}

type realHealthOVSFixture struct {
	mod      *module
	harness  *simulatedOVSHarness
	store    *wanstate.Store
	logger   *slog.Logger
	requests chan string
	health   *health.Module
	prober   *controlledHealthProber
}

func newRealHealthOVSFixture(
	t *testing.T,
	settings ovsconfig.Config,
	readNeighbors func(context.Context, ovsconfig.Config) (map[netip.Addr]string, error),
) *realHealthOVSFixture {
	t.Helper()

	harness := new(simulatedOVSHarness)
	store := wanstate.New()
	requests := make(chan string, 32)
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(settings), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	mod.subscribeNeigh = func(
		_ chan<- netlink.NeighUpdate,
		_ <-chan struct{},
		_ netlink.NeighSubscribeOptions,
	) error {
		return nil
	}
	if readNeighbors != nil {
		mod.readTunnelNeighbors = readNeighbors
	}

	stubConnectedMonitor(mod)
	mod.setup = harness.setup

	env := testOVSEnv(logger, store, 10*time.Second)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = mod.Shutdown(context.Background(), logger)
	})

	prober := new(controlledHealthProber)
	prober.pass.Store(true)

	healthCfg := health.Config{
		Timeout:           time.Second,
		Interval:          time.Hour,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		WANs: []health.WAN{
			{ID: "wan-a", Name: "wan-a", Iface: "wan0"},
		},
	}
	healthMod, err := health.New(healthCfg)
	if err != nil {
		t.Fatal(err)
	}

	healthCtx, cancelHealth := context.WithCancel(t.Context())
	deps := health.Dependencies{
		Log:          logger,
		LiveState:    store,
		OnTransition: env.RequestReconcile,
		Prober:       prober,
		LinkState:    prober,
	}
	if err := healthMod.InitWithDependencies(healthCtx, deps); err != nil {
		cancelHealth()
		t.Fatal(err)
	}

	t.Cleanup(func() {
		cancelHealth()
		healthMod.Wait()
	})

	// Run initial passing health probe so wan-a starts healthy.
	healthMod.TriggerStartupProbe()
	waitForHealthCondition(
		t,
		store,
		requests,
		"initial healthy probe",
		func(h wanstate.MemberHealth) bool {
			return !healthMod.StartupProbePending() && h.Verdict == wanstate.HealthHealthy
		},
	)
	drainRequests(requests)

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	convergeOpenFlow(t, mod, harness, logger, requests, 1, 0, "startup convergence")
	if harness.refreshCount() != 0 {
		t.Fatalf("initial startup refreshCount = %d, want 0", harness.refreshCount())
	}

	return &realHealthOVSFixture{
		mod:      mod,
		harness:  harness,
		store:    store,
		logger:   logger,
		requests: requests,
		health:   healthMod,
		prober:   prober,
	}
}

func waitForHealthCondition(
	t *testing.T,
	store *wanstate.Store,
	requests <-chan string,
	label string,
	predicate func(wanstate.MemberHealth) bool,
) {
	t.Helper()

	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	for {
		if predicate(store.Snapshot().Health["wan-a"]) {
			return
		}

		select {
		case <-requests:
		case <-timer.C:
			t.Fatalf(
				"timed out waiting for %s; health=%+v",
				label,
				store.Snapshot().Health["wan-a"],
			)
		}
	}
}

func drainRequests(requests <-chan string) {
	for {
		select {
		case <-requests:
		default:
			return
		}
	}
}

func runFailedHealthCycleAndReconcile(
	t *testing.T,
	f *realHealthOVSFixture,
	wantFailures uint32,
) {
	t.Helper()

	installsBefore := f.harness.snapshotStats().installs
	f.prober.pass.Store(false)
	f.health.TriggerStartupProbe()
	waitForHealthCondition(
		t,
		f.store,
		f.requests,
		fmt.Sprintf("failed probe %d", wantFailures),
		func(h wanstate.MemberHealth) bool {
			return !f.health.StartupProbePending() &&
				h.Verdict == wanstate.HealthUnhealthy &&
				h.ConsecutiveFailures == wantFailures
		},
	)
	drainRequests(f.requests)

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("reconcile after failure %d error = %v, want nil", wantFailures, err)
	}

	waitForRequestReason(
		t,
		f.requests,
		"OVS configuration applied",
		fmt.Sprintf("worker apply after failure %d", wantFailures),
	)

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("worker confirm after failure %d error = %v, want nil", wantFailures, err)
	}

	if f.harness.snapshotStats().installs <= installsBefore {
		t.Fatalf(
			"installs after failure %d did not advance (still %d)",
			wantFailures,
			installsBefore,
		)
	}
}

func TestVLANOnlyConfigNeverRefreshesTable0OnFailedHealthChecks(t *testing.T) {
	t.Parallel()

	var readCalls atomic.Int32
	settings := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-vlan",
		DatapathType:       "doca",
		Ports: []ovsconfig.Port{
			{Name: "p0", Type: "system"},
			{Name: "wan-a", Type: "internal"},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              "/run/openvswitch/br-vlan.mgmt",
		},
	}

	f := newRealHealthOVSFixture(
		t,
		settings,
		func(context.Context, ovsconfig.Config) (map[netip.Addr]string, error) {
			readCalls.Add(1)

			return map[netip.Addr]string{}, nil
		},
	)

	for failures := uint32(1); failures <= 4; failures++ {
		runFailedHealthCycleAndReconcile(t, f, failures)
	}

	if f.harness.refreshCount() != 0 {
		t.Fatalf("VLAN-only config refreshCount = %d, want 0", f.harness.refreshCount())
	}

	if readCalls.Load() != 0 {
		t.Fatalf("VLAN-only config queried OVS tunnel neighbors %d times, want 0", readCalls.Load())
	}
}

func TestTunnelConfigSamePeerMACDoesNotRefreshTable0OnFailedHealthChecks(t *testing.T) {
	t.Parallel()

	peerIP := netip.MustParseAddr("192.0.2.1")
	settings := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-tunnel",
		DatapathType:       "doca",
		Ports: []ovsconfig.Port{
			{
				Name:    "vxlan0",
				Type:    "vxlan",
				Options: []ovsconfig.Option{{Name: "remote_ip", Value: peerIP.String()}},
			},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              "/run/openvswitch/br-tunnel.mgmt",
		},
	}

	f := newRealHealthOVSFixture(
		t,
		settings,
		func(context.Context, ovsconfig.Config) (map[netip.Addr]string, error) {
			return map[netip.Addr]string{peerIP: "02:00:00:00:00:11"}, nil
		},
	)

	for failures := uint32(1); failures <= 4; failures++ {
		runFailedHealthCycleAndReconcile(t, f, failures)
	}

	if f.harness.refreshCount() != 0 {
		t.Fatalf("unchanged tunnel peer MAC refreshCount = %d, want 0", f.harness.refreshCount())
	}
}

func TestTunnelConfigPeerMACRelearnedRefreshesTable0Once(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pidPath := filepath.Join(dir, ovsPIDFileName)
	if err := os.WriteFile(pidPath, []byte("5150\n"), 0o600); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	ctlPath := filepath.Join(dir, "ovs-vswitchd.5150.ctl")
	listener, err := net.Listen("unix", ctlPath)
	if err != nil {
		t.Fatalf("listen fake control socket: %v", err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	var dumpMu sync.Mutex
	currentDump := "IP MAC Bridge\n===\n192.0.2.1 02:00:00:00:00:11 br-underlay\n"
	setDump := func(next string) {
		dumpMu.Lock()
		currentDump = next
		dumpMu.Unlock()
	}

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			var req struct {
				ID int `json:"id"`
			}
			_ = json.NewDecoder(conn).Decode(&req)

			dumpMu.Lock()
			replyText := currentDump
			dumpMu.Unlock()

			_ = json.NewEncoder(conn).Encode(
				struct {
					ID     int    `json:"id"`
					Result string `json:"result"`
				}{
					ID:     req.ID,
					Result: replyText,
				},
			)
			_ = conn.Close()
		}
	}()

	settings := ovsconfig.Config{
		Socket:             filepath.Join(dir, "db.sock"),
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-tunnel",
		DatapathType:       "doca",
		Ports: []ovsconfig.Port{
			{
				Name:    "vxlan0",
				Type:    "vxlan",
				Options: []ovsconfig.Option{{Name: "remote_ip", Value: "192.0.2.1"}},
			},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              filepath.Join(dir, "br-tunnel.mgmt"),
		},
	}

	// Uses default readOVSTunnelNeighbors backed by the fake control socket.
	f := newRealHealthOVSFixture(t, settings, nil)

	// Peer neighbor disappears during failure 1 -> no refresh yet.
	setDump("IP MAC Bridge\n===\n")
	runFailedHealthCycleAndReconcile(t, f, 1)
	if f.harness.refreshCount() != 0 {
		t.Fatalf("after peer disappeared refreshCount = %d, want 0", f.harness.refreshCount())
	}

	// OVS learns peer hardware address again during failure 2 -> exactly 1 refresh.
	setDump("IP MAC Bridge\n===\n192.0.2.1 02:00:00:00:00:11 br-underlay\n")
	runFailedHealthCycleAndReconcile(t, f, 2)
	if f.harness.refreshCount() != 1 {
		t.Fatalf("after peer re-learned refreshCount = %d, want 1", f.harness.refreshCount())
	}

	// Peer hardware address stays unchanged during failure 3 -> no second refresh.
	runFailedHealthCycleAndReconcile(t, f, 3)
	if f.harness.refreshCount() != 1 {
		t.Fatalf(
			"after unchanged re-learned peer refreshCount = %d, want 1",
			f.harness.refreshCount(),
		)
	}
}

func TestControlSocketPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pidPath := filepath.Join(dir, ovsPIDFileName)
	if err := os.WriteFile(pidPath, []byte("4242\n"), 0o600); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	settings := ovsconfig.Config{
		Socket: filepath.Join(dir, "db.sock"),
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Socket: filepath.Join(dir, "br-mwan.mgmt"),
		},
	}

	got, err := ControlSocketPath(t.Context(), settings)
	if err != nil {
		t.Fatalf("ControlSocketPath error = %v", err)
	}

	want := filepath.Join(dir, "ovs-vswitchd.4242.ctl")
	if got != want {
		t.Fatalf("ControlSocketPath = %q, want %q", got, want)
	}

	if err := os.WriteFile(pidPath, []byte("not-a-pid\n"), 0o600); err != nil {
		t.Fatalf("overwrite pid file: %v", err)
	}

	if _, err := ControlSocketPath(t.Context(), settings); !errors.Is(err, errTunnelControlPID) {
		t.Fatalf("invalid PID error = %v, want errTunnelControlPID", err)
	}
}
