package ovs

// Table-0 refresh tests verify that WAN health changes and netlink neighbor
// updates for configured tunnel endpoints trigger table-0 refreshes without
// dialing ovs-vswitchd, and that the neighbor watcher stops cleanly on
// shutdown or tunnel removal.
//
// Example:
//
//	RTM_NEWNEIGH for vxlan0 remote_ip 192.0.2.1 with MAC 02:00:00:00:00:99
//	-> watcher requests reconcile and worker applies setup with refreshTable0=true

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func (h *simulatedOVSHarness) lastRefresh() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.lastRefreshTable0
}

func TestNeighborTrackerFiltersAndDeduplicates(t *testing.T) {
	t.Parallel()

	targetIP := netip.MustParseAddr("192.0.2.1")
	otherIP := netip.MustParseAddr("198.51.100.9")

	var tracker neighborTracker
	tracker.configure(true, map[netip.Addr]struct{}{targetIP: {}}, false)

	// Unrelated IP does not trigger a refresh.
	if tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      otherIP,
		mac:     "02:00:00:00:00:aa",
		state:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("unrelated neighbor event triggered refresh")
	}

	// Unresolved state does not trigger a refresh.
	if tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "",
		state:   netlink.NUD_INCOMPLETE,
	}) {
		t.Fatal("incomplete neighbor event triggered refresh")
	}

	// First resolved MAC triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "02:00:00:00:00:11",
		state:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("initial resolved neighbor event did not trigger refresh")
	}

	// Identical MAC does not trigger another refresh.
	if tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "02:00:00:00:00:11",
		state:   netlink.NUD_STALE,
	}) {
		t.Fatal("unchanged neighbor MAC triggered refresh")
	}

	// Changed MAC triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "02:00:00:00:00:22",
		state:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("changed neighbor MAC did not trigger refresh")
	}

	// RTM_DELNEIGH clears the cached MAC without triggering an immediate refresh.
	if tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_DELNEIGH,
		ip:      targetIP,
		mac:     "",
		state:   0,
	}) {
		t.Fatal("neighbor delete triggered refresh")
	}

	// Re-learning the identical MAC after deletion triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "02:00:00:00:00:22",
		state:   netlink.NUD_REACHABLE,
	}) {
		t.Fatal("re-learned neighbor MAC after delete did not trigger refresh")
	}

	// NUD_FAILED clears the cached MAC without triggering a refresh.
	if tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "",
		state:   netlink.NUD_FAILED,
	}) {
		t.Fatal("NUD_FAILED neighbor event triggered refresh")
	}

	// Re-learning after NUD_FAILED triggers a refresh.
	if !tracker.handleEvent(neighborEvent{
		msgType: unix.RTM_NEWNEIGH,
		ip:      targetIP,
		mac:     "02:00:00:00:00:22",
		state:   netlink.NUD_REACHABLE,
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
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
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
	mod.clock = clk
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

func TestHealthChangeWithoutNeighborEventRefreshesTable0(t *testing.T) {
	f := newWorkerModuleFixture(t)

	// Steady state with identical health does not refresh table 0.
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("steady reconcile error = %v, want nil", err)
	}

	if f.harness.lastRefresh() {
		t.Fatal("steady reconcile refreshed table 0 without health or neighbor change")
	}

	// Failed health check without verdict change does not spam refreshes.
	f.store.RecordFailedProbeCycle()
	_ = receiveChannel(t, f.requests, "failed probe request")
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("failed probe reconcile error = %v, want nil", err)
	}

	if f.harness.lastRefresh() {
		t.Fatal("unchanged health after failed probe refreshed table 0")
	}

	// Health verdict change refreshes table 0 even with no netlink event (DPDK path).
	f.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthUnhealthy},
	})
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("unhealthy reconcile error = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "unhealthy pass"); err != nil {
		t.Fatalf("unhealthy confirm error = %v, want nil", err)
	}

	if !f.harness.lastRefresh() {
		t.Fatal("health verdict change did not trigger table-0 refresh")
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
