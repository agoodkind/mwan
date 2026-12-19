package ovs

// Conditional table-0 refresh tests verify that failed WAN health checks read
// OVS tunnel neighbor state and refresh one owned table-0 rule only when OVS
// learned a tunnel far-end hardware address again.
//
// Example:
//
//	vxlan0 neighbor transitions from unknown to 02:00:00:00:00:99 -> refresh runs once

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

var errSimulatedTunnelRead = errors.New("simulated OVS control socket failure")

func (h *simulatedOVSHarness) lastRefresh() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.lastRefreshTable0
}

func (h *simulatedOVSHarness) lastHealthVerdict(connection string) wanstate.Health {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.lastHealth[connection].Verdict
}

func runFailedProbePass(t *testing.T, f *workerModuleFixture, label string) {
	t.Helper()

	f.store.RecordFailedProbeCycle()
	reason := receiveChannel(t, f.requests, label+" request")
	if reason != "health probe cycle failed" {
		t.Fatalf("%s request reason = %q, want %q", label, reason, "health probe cycle failed")
	}

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("%s enqueue reconcile error = %v, want nil", label, err)
	}

	if err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, label); err != nil {
		t.Fatalf("%s confirm error = %v, want nil", label, err)
	}
}

func tunnelSnapshotUnknown(rev uint64) tunnelNeighborSnapshot {
	return tunnelNeighborSnapshot{
		initialized:    false,
		hasTunnels:     true,
		endpoints:      map[string]tunnelEndpointState{"vxlan0": {known: false, mac: ""}},
		otherEntries:   nil,
		revReconfigure: rev,
	}
}

func tunnelSnapshotKnown(mac string, rev uint64) tunnelNeighborSnapshot {
	return tunnelNeighborSnapshot{
		initialized:    false,
		hasTunnels:     true,
		endpoints:      map[string]tunnelEndpointState{"vxlan0": {known: true, mac: mac}},
		otherEntries:   nil,
		revReconfigure: rev,
	}
}

func TestConditionalTable0RefreshLifecycle(t *testing.T) {
	f := newWorkerModuleFixture(t)

	// Row 1: Failed health checks while the far end stays unknown do not refresh.
	f.setTunnelState(tunnelSnapshotUnknown(10), nil)
	runFailedProbePass(t, f, "unknown pass 1")
	if f.harness.lastRefresh() {
		t.Fatal("pass 1 refreshed while far end stayed unknown")
	}

	runFailedProbePass(t, f, "unknown pass 2")
	if f.harness.lastRefresh() {
		t.Fatal("pass 2 refreshed while far end stayed unknown")
	}

	// Row 2: Failed health check after OVS learned the far end again refreshes once.
	f.setTunnelState(tunnelSnapshotKnown("02:00:00:00:00:11", 11), nil)
	runFailedProbePass(t, f, "learned pass 1")
	if !f.harness.lastRefresh() {
		t.Fatal("learned pass 1 did not refresh")
	}

	// Row 3: More failed checks without a new change do not refresh again.
	runFailedProbePass(t, f, "steady pass 1")
	if f.harness.lastRefresh() {
		t.Fatal("steady pass 1 refreshed without a tunnel state change")
	}

	runFailedProbePass(t, f, "steady pass 2")
	if f.harness.lastRefresh() {
		t.Fatal("steady pass 2 refreshed without a tunnel state change")
	}

	// Row 4: Far end becomes unknown and known a second time -> refreshes once more.
	f.setTunnelState(tunnelSnapshotUnknown(12), nil)
	runFailedProbePass(t, f, "unknown again pass")
	if f.harness.lastRefresh() {
		t.Fatal("unknown again pass refreshed while far end was unknown")
	}

	f.setTunnelState(tunnelSnapshotKnown("02:00:00:00:00:11", 13), nil)
	runFailedProbePass(t, f, "learned pass 2")
	if !f.harness.lastRefresh() {
		t.Fatal("learned pass 2 did not refresh after second learn")
	}
}

func TestConditionalTable0RefreshRevReconfigureBetweenChecks(t *testing.T) {
	f := newWorkerModuleFixture(t)

	// Establish known state with an initial unknown -> known transition.
	f.setTunnelState(tunnelSnapshotUnknown(20), nil)
	runFailedProbePass(t, f, "initial unknown")
	f.setTunnelState(tunnelSnapshotKnown("02:00:00:00:00:22", 21), nil)
	runFailedProbePass(t, f, "initial learn")
	if !f.harness.lastRefresh() {
		t.Fatal("initial learn did not refresh")
	}

	// Expire and re-learn of the identical MAC between two failed checks advances
	// rev_reconfigure without unrelated neighbor changes -> refreshes once more.
	f.setTunnelState(tunnelSnapshotKnown("02:00:00:00:00:22", 23), nil)
	runFailedProbePass(t, f, "between-checks relearn")
	if !f.harness.lastRefresh() {
		t.Fatal("between-checks rev_reconfigure advance did not refresh")
	}

	// An advance equal to unrelated neighbor changes does not refresh.
	withOther := tunnelSnapshotKnown("02:00:00:00:00:22", 24)
	withOther.otherEntries = map[neighborKey]string{
		{bridge: "br-other", ip: netip.MustParseAddr("198.51.100.9")}: "02:00:00:00:00:99",
	}
	f.setTunnelState(withOther, nil)
	runFailedProbePass(t, f, "unrelated neighbor change")
	if f.harness.lastRefresh() {
		t.Fatal("unrelated neighbor rev_reconfigure advance triggered refresh")
	}
}

func TestConditionalTable0RefreshStateReadFailureStillAppliesOpenFlowAndRetries(t *testing.T) {
	f := newWorkerModuleFixture(t)

	var logBuf bytes.Buffer
	prevDefault := slog.Default()
	handlerOpts := &slog.HandlerOptions{
		AddSource:   false,
		Level:       slog.LevelError,
		ReplaceAttr: nil,
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, handlerOpts)))
	t.Cleanup(func() { slog.SetDefault(prevDefault) })

	// Row 5: State read fails -> logs ERROR, skips refresh, still applies health update.
	var empty tunnelNeighborSnapshot
	f.setTunnelState(empty, errSimulatedTunnelRead)
	unhealthy := map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthUnhealthy},
	}
	f.store.SetHealth(unhealthy)
	runFailedProbePass(t, f, "failed read pass")

	if f.harness.lastRefresh() {
		t.Fatal("failed read pass triggered table-0 refresh")
	}

	if got := f.harness.lastHealthVerdict("wan-a"); got != wanstate.HealthUnhealthy {
		t.Fatalf("applied wan-a verdict = %v, want HealthUnhealthy", got)
	}

	if !strings.Contains(logBuf.String(), "OVS tunnel neighbor state read failed") {
		t.Fatalf("error log missing state read failure: %q", logBuf.String())
	}

	readsAfterFailure := f.tunnelReadCount()
	if readsAfterFailure != 1 {
		t.Fatalf("tunnelReadCount = %d after first failure, want 1", readsAfterFailure)
	}

	// Next failed health check retries the state read because lastFailedProbeEpoch stayed behind.
	f.setTunnelState(tunnelSnapshotUnknown(30), nil)
	runFailedProbePass(t, f, "retry read pass")
	if got := f.tunnelReadCount(); got != 2 {
		t.Fatalf("tunnelReadCount = %d after retry, want 2", got)
	}
}

func TestConditionalTable0RefreshNoTunnelsConfigSkipsRefresh(t *testing.T) {
	f := newWorkerModuleFixture(t)

	// Row 6: Config without a tunnel port never refreshes.
	noTunnels := tunnelNeighborSnapshot{
		initialized:    false,
		hasTunnels:     false,
		endpoints:      nil,
		otherEntries:   nil,
		revReconfigure: 0,
	}
	f.setTunnelState(noTunnels, nil)
	runFailedProbePass(t, f, "no tunnels pass 1")
	if f.harness.lastRefresh() {
		t.Fatal("config without tunnels refreshed on pass 1")
	}

	runFailedProbePass(t, f, "no tunnels pass 2")
	if f.harness.lastRefresh() {
		t.Fatal("config without tunnels refreshed on pass 2")
	}
}

func TestConditionalTable0RefreshColdStartRefreshesOnceWhenLearned(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	harness := new(simulatedOVSHarness)
	store := wanstate.New()
	requests := make(chan string, 16)
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

	cfg := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-cold",
		DatapathType:       "netdev",
		Offload:            "",
		Ports: []ovsconfig.Port{
			{Name: "vxlan0", Type: "vxlan", OFPortRequest: nil, MTU: nil, Options: nil},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Mappings:            nil,
			Socket:              "/run/openvswitch/br-cold.mgmt",
			Flows:               nil,
			Groups:              nil,
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) { return cloneOVSConfig(cfg), nil })
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	mod.clock = clk
	stubConnectedMonitor(mod)
	mod.setup = harness.setup
	mod.readTunnelState = func(
		_ context.Context,
		_ ovsconfig.Config,
	) (tunnelNeighborSnapshot, error) {
		return tunnelSnapshotKnown("02:00:00:00:00:55", 5), nil
	}
	mod.readRevReconfigure = nil

	// Start with wan-a unhealthy so hadAllHealthy stays false during startup.
	unhealthy := map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthUnhealthy},
	}
	store.SetHealth(unhealthy)
	env := testOVSEnv(logger, store, 10*time.Second)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	convergeOpenFlow(t, mod, harness, logger, requests, 1, 0, "cold startup convergence")

	var empty tunnelNeighborSnapshot
	fixture := &workerModuleFixture{
		mod:         mod,
		loader:      nil,
		harness:     harness,
		clk:         clk,
		store:       store,
		recorder:    nil,
		requests:    requests,
		mu:          sync.Mutex{},
		current:     cfg,
		retryWaits:  nil,
		retryCh:     nil,
		tunnelState: empty,
		tunnelErr:   nil,
		tunnelReads: 0,
		logger:      logger,
	}
	runFailedProbePass(t, fixture, "cold start learned pass")
	if !harness.lastRefresh() {
		t.Fatal("cold start pass did not refresh when far end became known")
	}
}

func startFakeOVSControlServer(
	t *testing.T,
	handler func(method string, params []string) (string, string),
) (string, func() []string) {
	t.Helper()

	dir := t.TempDir()
	pid := 4242
	pidPath := filepath.Join(dir, ovsPIDFileName)
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	ctlPath := filepath.Join(dir, "ovs-vswitchd.4242.ctl")
	listener, err := net.Listen("unix", ctlPath)
	if err != nil {
		t.Fatalf("listen unix control socket: %v", err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	var mu sync.Mutex
	var methods []string

	go serveFakeOVSControl(listener, handler, &mu, &methods)

	recorded := func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string(nil), methods...)
	}

	return dir, recorded
}

func serveFakeOVSControl(
	listener net.Listener,
	handler func(method string, params []string) (string, string),
	mu *sync.Mutex,
	methods *[]string,
) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		go handleFakeOVSControlConn(conn, handler, mu, methods)
	}
}

func handleFakeOVSControlConn(
	conn net.Conn,
	handler func(method string, params []string) (string, string),
	mu *sync.Mutex,
	methods *[]string,
) {
	defer func() { _ = conn.Close() }()

	dec := json.NewDecoder(conn)
	enc := json.NewEncoder(conn)

	for {
		var req ovsRPCRequest
		if err := dec.Decode(&req); err != nil {
			return
		}

		mu.Lock()
		*methods = append(*methods, req.Method)
		mu.Unlock()

		res, rpcErr := handler(req.Method, req.Params)
		reply := struct {
			ID     int `json:"id"`
			Result any `json:"result"`
			Error  any `json:"error"`
		}{
			ID:     req.ID,
			Result: res,
			Error:  nil,
		}
		if rpcErr != "" {
			reply.Result = nil
			reply.Error = rpcErr
		}

		if err := enc.Encode(reply); err != nil {
			return
		}
	}
}

func TestReadOVSTunnelStateUnixJSONRPC(t *testing.T) {
	t.Parallel()

	handler := func(method string, params []string) (string, string) {
		switch method {
		case "ofproto/list-tunnels":
			lines := []string{
				"port 3: vxlan-known (vxlan: 192.0.2.2->192.0.2.1, key=42, dp port=3)",
				"port 4: vxlan-missing (vxlan: ::->2001:db8::9, key=43, dp port=4)",
				"port 5: ignored-port (vxlan: 192.0.2.2->192.0.2.99, dp port=5)",
			}

			return strings.Join(lines, "\n"), ""
		case "ovs/route/lookup":
			if len(params) > 0 && strings.HasPrefix(params[0], "192.0.2.1/32") {
				return "src 192.0.2.2\ngateway 192.0.2.254\ndev br-mwan\n", ""
			}

			return "", "Not found"
		case "tnl/neigh/show":
			lines := []string{
				"IP              MAC                Bridge",
				"==========================================",
				"192.0.2.254     02:00:00:00:00:AA  br-mwan",
				"2001:db8::9     02:00:00:00:00:BB  br-mwan  STALE",
				"198.51.100.7    02:00:00:00:00:CC  br-other",
			}

			return strings.Join(lines, "\n"), ""
		case "coverage/read-counter":
			return "42\n", ""
		default:
			return "", "unknown method"
		}
	}
	dir, _ := startFakeOVSControlServer(t, handler)

	settings := ovsconfig.Config{
		Socket:             filepath.Join(dir, "db.sock"),
		TimeoutMillis:      2000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 0,
		Bridge:             "br-mwan",
		DatapathType:       "netdev",
		Offload:            "",
		Ports: []ovsconfig.Port{
			{Name: "vxlan-known", Type: "vxlan", OFPortRequest: nil, MTU: nil, Options: nil},
			{Name: "vxlan-missing", Type: "vxlan", OFPortRequest: nil, MTU: nil, Options: nil},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2000,
			ReconnectMaxMillis:  1000,
			Mappings:            nil,
			Socket:              filepath.Join(dir, "br-mwan.mgmt"),
			Flows:               nil,
			Groups:              nil,
		},
	}

	snap, err := readOVSTunnelState(t.Context(), settings)
	if err != nil {
		t.Fatalf("readOVSTunnelState error = %v", err)
	}

	if !snap.hasTunnels || snap.revReconfigure != 42 {
		t.Fatalf("snap = %+v, want hasTunnels=true revReconfigure=42", snap)
	}

	known := snap.endpoints["vxlan-known"]
	if !known.known || known.mac != "02:00:00:00:00:aa" {
		t.Fatalf("vxlan-known = %+v, want known mac 02:00:00:00:00:aa", known)
	}

	missing := snap.endpoints["vxlan-missing"]
	if missing.known {
		t.Fatalf("vxlan-missing = %+v, want known=false", missing)
	}

	otherKey := neighborKey{bridge: "br-other", ip: netip.MustParseAddr("198.51.100.7")}
	if got := snap.otherEntries[otherKey]; got != "02:00:00:00:00:cc" {
		t.Fatalf("otherEntries[%+v] = %q, want 02:00:00:00:00:cc", otherKey, got)
	}
}

func TestReadOVSTunnelStateSkipsExtraRPCsWithoutConfiguredTunnels(t *testing.T) {
	t.Parallel()

	handler := func(method string, _ []string) (string, string) {
		if method == "ofproto/list-tunnels" {
			return "port 9: unrelated (vxlan: 192.0.2.2->192.0.2.1, dp port=9)\n", ""
		}

		return "", "unexpected RPC"
	}
	dir, methods := startFakeOVSControlServer(t, handler)

	settings := ovsconfig.Config{
		Socket:             filepath.Join(dir, "db.sock"),
		TimeoutMillis:      2000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 0,
		Bridge:             "br-mwan",
		DatapathType:       "netdev",
		Offload:            "",
		Ports: []ovsconfig.Port{
			{Name: "p0", Type: "internal", OFPortRequest: nil, MTU: nil, Options: nil},
		},
		OpenFlow: nil,
	}

	snap, err := readOVSTunnelState(t.Context(), settings)
	if err != nil {
		t.Fatalf("readOVSTunnelState error = %v", err)
	}

	if snap.hasTunnels {
		t.Fatalf("hasTunnels = true, want false")
	}

	gotMethods := methods()
	if len(gotMethods) != 1 || gotMethods[0] != "ofproto/list-tunnels" {
		t.Fatalf("RPC methods = %v, want [ofproto/list-tunnels]", gotMethods)
	}
}
