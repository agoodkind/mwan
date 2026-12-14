//go:build linux && cgo && netns

package ovs

// Bridge setup applies combined MTU and port updates in one reconciliation
// pass and restores all owned ports when OpenFlow installation fails.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestSetupMTUTransition(t *testing.T) {
	ovstest.Run(t, testMTUTransition)
}

func testMTUTransition(t *testing.T, sw *ovstest.Switch) {
	config := reconciliationBridge(t, sw, "br-mtu")
	config.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "wan-b", Type: "internal"},
		{
			Name: "vx0",
			Type: "vxlan",
			Options: []ovsconfig.Option{
				{Name: "key", Value: "42"},
				{Name: "remote_ip", Value: "192.0.2.1"},
			},
		},
		{Name: "lan", Type: "internal"},
	}
	forward := func(from, to string) ovsconfig.Flow {
		return ovsconfig.Flow{
			Name:     from,
			Priority: 100,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: from}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: to}},
		}
	}
	config.OpenFlow.Flows = []ovsconfig.Flow{
		forward("wan-a", "lan"),
		forward("lan", "wan-a"),
		forward("wan-b", "lan"),
	}
	ctx := t.Context()
	if err := Setup(ctx, config, nil); err != nil {
		t.Fatal(err)
	}

	checkPortMTU(t, config, "wan-a", 1600)
	wanB := readTestInterface(t, ctx, config, "wan-b")
	if wanB.OpenFlow == nil || *wanB.OpenFlow <= 0 {
		t.Fatalf("OVS did not assign an OpenFlow port to wan-b: %+v", wanB)
	}
	priorWanBPort := *wanB.OpenFlow

	// A rejected OpenFlow update after combined MTU, option, and port removal
	// edits must restore all owned ports including wan-b's OpenFlow port number.
	updated := config
	updated.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1500)},
		{
			Name: "vx0",
			Type: "vxlan",
			Options: []ovsconfig.Option{
				{Name: "key", Value: "42"},
				{Name: "remote_ip", Value: "192.0.2.2"},
			},
		},
		{Name: "lan", Type: "internal"},
	}
	updated.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: config.OpenFlow.UpdateTimeoutMillis,
		ReconnectMaxMillis:  config.OpenFlow.ReconnectMaxMillis,
		Socket:              config.OpenFlow.Socket,
		Flows: []ovsconfig.Flow{
			{
				Name:     "wan-a",
				Priority: 101,
				Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
				Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "lan"}},
			},
			forward("lan", "wan-a"),
		},
	}

	failure := errors.New("reject the OpenFlow bundle")
	reject := func(
		_ context.Context,
		_ databaseClient,
		_ ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
	) error {
		return failure
	}
	if err := setupWithInstaller(ctx, updated, nil, false, reject); !errors.Is(err, failure) {
		t.Fatalf("expected installer failure, got %v", err)
	}

	checkPortMTU(t, config, "wan-a", 1600)
	if got := readTestInterface(t, ctx, config, "vx0").Options["remote_ip"]; got != "192.0.2.1" {
		t.Fatalf("vx0 remote_ip after rollback = %q, want 192.0.2.1", got)
	}
	restoredWanB := readTestInterface(t, ctx, config, "wan-b")
	if restoredWanB.OpenFlow == nil || *restoredWanB.OpenFlow != priorWanBPort {
		t.Fatalf(
			"wan-b OpenFlow port after rollback = %v, want %d",
			restoredWanB.OpenFlow,
			priorWanBPort,
		)
	}

	// Applying the combined MTU, option, and port edits with a working OpenFlow
	// socket succeeds in one Setup call.
	if err := Setup(ctx, updated, nil); err != nil {
		t.Fatal(err)
	}
	checkPortMTU(t, updated, "wan-a", 1500)
	if got := readTestInterface(t, ctx, updated, "vx0").Options["remote_ip"]; got != "192.0.2.2" {
		t.Fatalf("vx0 remote_ip after update = %q, want 192.0.2.2", got)
	}
	flows := runReconciliationOFCTL(t, updated, "dump-flows")
	if !strings.Contains(flows, "priority=101") {
		t.Fatalf("OVS did not install the updated flow priority: %s", flows)
	}

	updated.Ports[0].MTU = nil
	if err := Setup(ctx, updated, nil); err != nil {
		t.Fatal(err)
	}
	if readTestInterface(t, ctx, updated, "wan-a").MTURequest != nil {
		t.Fatal("OVS retained the old MTU request")
	}
}

func checkPortMTU(t *testing.T, config ovsconfig.Config, name string, mtu int) {
	t.Helper()

	port := readTestInterface(t, t.Context(), config, name)
	if port.MTU == nil || *port.MTU != mtu || port.MTURequest == nil || *port.MTURequest != mtu {
		t.Fatalf(
			"interface %q MTU = (%v, req=%v), want (%d, %d)",
			name,
			port.MTU,
			port.MTURequest,
			mtu,
			mtu,
		)
	}
}

func readOVSNextCfg(t *testing.T, ctx context.Context, dbSocket string) string {
	t.Helper()

	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		cmdCtx,
		"ovs-vsctl",
		"--db=unix:"+dbSocket,
		"--timeout=5",
		"get",
		"Open_vSwitch",
		".",
		"next_cfg",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("read Open_vSwitch next_cfg: %v: %s", err, out)
	}

	return strings.TrimSpace(string(out))
}

func startOpenFlowProxy(
	t *testing.T,
	dir string,
	upstream string,
) (string, *atomic.Bool, *atomic.Bool) {
	t.Helper()

	socket := filepath.Join(dir, "proxy.mgmt")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatalf("listen on OpenFlow proxy socket %s: %v", socket, err)
	}

	dropNextBundle := new(atomic.Bool)
	stallNextBundle := new(atomic.Bool)
	t.Cleanup(func() {
		_ = listener.Close()
	})

	go func() {
		for {
			clientConn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			go forwardOpenFlowProxyConn(clientConn, upstream, dropNextBundle, stallNextBundle)
		}
	}()

	return socket, dropNextBundle, stallNextBundle
}

func forwardOpenFlowProxyConn(
	clientConn net.Conn,
	upstream string,
	dropNextBundle *atomic.Bool,
	stallNextBundle *atomic.Bool,
) {
	defer func() { _ = clientConn.Close() }()

	var dialer net.Dialer
	upstreamConn, err := dialer.Dial("unix", upstream)
	if err != nil {
		return
	}

	defer func() { _ = upstreamConn.Close() }()

	go func() {
		_, _ = io.Copy(clientConn, upstreamConn)
		_ = clientConn.Close()
	}()

	var header [flowHeaderLength]byte
	for {
		if _, err := io.ReadFull(clientConn, header[:]); err != nil {
			return
		}

		length := int(binary.BigEndian.Uint16(header[2:4]))
		if length < flowHeaderLength {
			return
		}

		frame := make([]byte, length)
		copy(frame, header[:])
		if _, err := io.ReadFull(clientConn, frame[flowHeaderLength:]); err != nil {
			return
		}

		if header[1] == openflow15.Type_BundleControl &&
			dropNextBundle.CompareAndSwap(true, false) {
			return
		}

		if (header[1] == openflow15.Type_MultiPartRequest ||
			header[1] == openflow15.Type_BundleControl) &&
			stallNextBundle.CompareAndSwap(true, false) {
			_, _ = io.Copy(io.Discard, clientConn)

			return
		}

		if _, err := upstreamConn.Write(frame); err != nil {
			return
		}
	}
}

func TestWrongOpenFlowSocketSkipsPortChange(t *testing.T) {
	ovstest.Run(t, testWrongOpenFlowSocketSkipsPortChange)
}

func testWrongOpenFlowSocketSkipsPortChange(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	current := reconciliationBridge(t, sw, "br-preflight")
	current.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	current.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "forward",
			Priority: 100,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "lan"}},
		},
	}

	other := reconciliationBridge(t, sw, "br-other")
	other.Ports = []ovsconfig.Port{{Name: "other0", Type: "internal", MTU: new(1500)}}
	if err := Setup(ctx, other, nil); err != nil {
		t.Fatal(err)
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return current, nil }))
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(
		ctx,
		&ifmgr.Env{Log: logger, ReconcileInterval: 10 * time.Second},
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	if err := mod.Reconcile(ctx, logger); err != nil {
		t.Fatal(err)
	}
	checkPortMTU(t, current, "wan-a", 1600)

	beforeCfg := readOVSNextCfg(t, ctx, sw.DatabaseSocket)

	// Missing OpenFlow socket with pending MTU change leaves mtu_request and next_cfg untouched.
	missingSocket := current
	missingSocket.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1500)},
		{Name: "lan", Type: "internal"},
	}
	missingSocket.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: current.OpenFlow.UpdateTimeoutMillis,
		ReconnectMaxMillis:  current.OpenFlow.ReconnectMaxMillis,
		Socket:              filepath.Join(sw.Dir, "missing.mgmt"),
		Flows:               current.OpenFlow.Flows,
	}
	current = missingSocket
	if err := mod.Reconcile(ctx, logger); err == nil {
		t.Fatal("expected Reconcile to fail for missing OpenFlow socket")
	}
	checkPortMTU(t, current, "wan-a", 1600)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != beforeCfg {
		t.Fatalf("missing OpenFlow socket advanced next_cfg from %s to %s", beforeCfg, got)
	}

	// Wrong bridge's OpenFlow socket also fails checkOpenFlowBridge before changing any port.
	wrongBridge := missingSocket
	wrongBridge.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: current.OpenFlow.UpdateTimeoutMillis,
		ReconnectMaxMillis:  current.OpenFlow.ReconnectMaxMillis,
		Socket:              sw.ManagementSocket("br-other"),
		Flows:               current.OpenFlow.Flows,
	}
	current = wrongBridge
	if err := mod.Reconcile(ctx, logger); !errors.Is(err, errOpenFlowBridge) {
		t.Fatalf("wrong bridge OpenFlow socket error = %v, want %v", err, errOpenFlowBridge)
	}
	checkPortMTU(t, current, "wan-a", 1600)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != beforeCfg {
		t.Fatalf("wrong bridge OpenFlow socket advanced next_cfg from %s to %s", beforeCfg, got)
	}
}

func TestRuleStepTimeoutBackoffAndHealthUpdateDuringWait(t *testing.T) {
	ovstest.Run(t, testRuleStepTimeoutBackoffAndHealthUpdateDuringWait)
}

func testRuleStepTimeoutBackoffAndHealthUpdateDuringWait(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	current := reconciliationBridge(t, sw, "br-backoff")
	current.PortRetryMaxMillis = 25000
	proxySocket, _, stallNextBundle := startOpenFlowProxy(t, sw.Dir, current.OpenFlow.Socket)
	current.OpenFlow.Socket = proxySocket
	current.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "wan-b", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	current.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:      "primary",
			Priority:  100,
			Condition: &ovsconfig.Condition{HealthyConnection: "wan-a"},
			Match:     []ovsconfig.Match{{Field: "in_port", Value: "lan"}},
			Actions:   []ovsconfig.Action{{ID: 1, Name: "output", Argument: "wan-a"}},
		},
		{
			Name:      "backup",
			Priority:  90,
			Condition: &ovsconfig.Condition{UnhealthyConnection: "wan-a"},
			Match:     []ovsconfig.Match{{Field: "in_port", Value: "lan"}},
			Actions:   []ovsconfig.Action{{ID: 1, Name: "output", Argument: "wan-b"}},
		},
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return current, nil }))
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk
	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthHealthy}})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(
		ctx,
		&ifmgr.Env{Log: logger, LiveState: store, ReconcileInterval: 10 * time.Second},
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	if err := mod.Reconcile(ctx, logger); err != nil {
		t.Fatal(err)
	}
	checkPortMTU(t, current, "wan-a", 1600)

	wanAPort := *readTestInterface(t, ctx, current, "wan-a").OpenFlow
	wanBPort := *readTestInterface(t, ctx, current, "wan-b").OpenFlow
	assertOutputPort := func(wantName string, wantPort int) {
		t.Helper()
		flows := runReconciliationOFCTL(t, current, "dump-flows")
		byNum := fmt.Sprintf("output:%d", wantPort)
		byName := fmt.Sprintf("output:%q", wantName)
		if !strings.Contains(flows, byNum) && !strings.Contains(flows, byName) {
			t.Fatalf("expected dump-flows to output to %s (%d): %s", wantName, wantPort, flows)
		}
	}
	assertOutputPort("wan-a", wanAPort)

	// Try #1 at t=0: rule-step timeout with pending MTU change rolls wan-a back to 1600.
	pending := current
	pending.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1500)},
		{Name: "wan-b", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	pending.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: 150,
		ReconnectMaxMillis:  current.OpenFlow.ReconnectMaxMillis,
		Socket:              proxySocket,
		Flows:               current.OpenFlow.Flows,
	}
	current = pending
	stallNextBundle.Store(true)
	err = mod.Reconcile(ctx, logger)
	if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 1 error = %v, want timeout", err)
	}
	checkPortMTU(t, current, "wan-a", 1600)
	cfgAfterTry1 := readOVSNextCfg(t, ctx, sw.DatabaseSocket)

	// At t=5s (during 10s wait), health flips to Unhealthy: rules update to wan-b without touching ports.
	clk.Advance(5 * time.Second)
	store.SetHealth(map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthUnhealthy}})
	if err := mod.Reconcile(ctx, logger); err == nil {
		t.Fatal("expected Reconcile during backoff wait to report pending port error")
	}
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != cfgAfterTry1 {
		t.Fatalf("reconcile at 5s advanced next_cfg from %s to %s", cfgAfterTry1, got)
	}
	checkPortMTU(t, current, "wan-a", 1600)
	assertOutputPort("wan-b", wanBPort)

	// At t=9s, port change still waits; at t=10s, try #2 runs, times out, and doubles wait to 20s.
	clk.Advance(4 * time.Second)
	_ = mod.Reconcile(ctx, logger)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != cfgAfterTry1 {
		t.Fatalf("reconcile at 9s advanced next_cfg from %s to %s", cfgAfterTry1, got)
	}

	clk.Advance(1 * time.Second)
	stallNextBundle.Store(true)
	err = mod.Reconcile(ctx, logger)
	if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 2 error = %v, want timeout", err)
	}
	checkPortMTU(t, current, "wan-a", 1600)
	cfgAfterTry2 := readOVSNextCfg(t, ctx, sw.DatabaseSocket)
	if cfgAfterTry2 == cfgAfterTry1 {
		t.Fatalf("try 2 at 10s did not advance next_cfg past %s", cfgAfterTry1)
	}

	// Wait doubled to 20s: at t=20s (+10s) and t=29s (+19s), port change stays on hold while health updates rules.
	clk.Advance(10 * time.Second)
	store.SetHealth(map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthHealthy}})
	_ = mod.Reconcile(ctx, logger)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != cfgAfterTry2 {
		t.Fatalf("reconcile at 20s advanced next_cfg from %s to %s", cfgAfterTry2, got)
	}
	assertOutputPort("wan-a", wanAPort)

	clk.Advance(9 * time.Second)
	_ = mod.Reconcile(ctx, logger)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != cfgAfterTry2 {
		t.Fatalf("reconcile at 29s advanced next_cfg from %s to %s", cfgAfterTry2, got)
	}

	// At t=30s (+20s), try #3 runs without stall and applies wan-a MTU 1500.
	clk.Advance(1 * time.Second)
	if err := mod.Reconcile(ctx, logger); err != nil {
		t.Fatalf("try 3 recovery error = %v", err)
	}
	checkPortMTU(t, current, "wan-a", 1500)
}

func TestModuleReconcileSuppressesRepeatedRollback(t *testing.T) {
	ovstest.Run(t, testModuleReconcileSuppressesRepeatedRollback)
}

func testModuleReconcileSuppressesRepeatedRollback(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	current := reconciliationBridge(t, sw, "br-rb-loop")
	proxySocket, dropNextBundle, _ := startOpenFlowProxy(t, sw.Dir, current.OpenFlow.Socket)
	current.OpenFlow.Socket = proxySocket
	current.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	current.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "forward",
			Priority: 100,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "lan"}},
		},
	}

	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return current, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(
		ctx,
		&ifmgr.Env{Log: logger, ReconcileInterval: 10 * time.Second},
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	if err := mod.Reconcile(ctx, logger); err != nil {
		t.Fatal(err)
	}
	checkPortMTU(t, current, "wan-a", 1600)

	// A lost OpenFlow connection during a port update rolls wan-a back to 1600
	// and retries the unchanged valid config after the backoff wait passes.
	transient := current
	transient.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1500)},
		{Name: "lan", Type: "internal"},
	}
	transient.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: current.OpenFlow.UpdateTimeoutMillis,
		ReconnectMaxMillis:  current.OpenFlow.ReconnectMaxMillis,
		Socket:              proxySocket,
		Flows: []ovsconfig.Flow{
			{
				Name:     "forward",
				Priority: 101,
				Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
				Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "lan"}},
			},
		},
	}
	current = transient
	dropNextBundle.Store(true)
	err = mod.Reconcile(ctx, logger)
	if err == nil || errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("expected temporary OpenFlow disconnect error, got %v", err)
	}
	checkPortMTU(t, current, "wan-a", 1600)

	clk.Advance(10 * time.Second)
	if err := mod.Reconcile(ctx, logger); err != nil {
		t.Fatalf("retry with unchanged valid config after temporary disconnect failed: %v", err)
	}
	checkPortMTU(t, current, "wan-a", 1500)
	if flows := runReconciliationOFCTL(t, current, "dump-flows"); !strings.Contains(
		flows,
		"priority=101",
	) {
		t.Fatalf("OVS did not install priority=101 after retry: %s", flows)
	}

	// An OpenFlow rejection from OVS rolls wan-a back to 1500 and suppresses
	// repeated port changes until the config changes, even after time passes.
	bad := current
	bad.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	bad.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: current.OpenFlow.UpdateTimeoutMillis,
		ReconnectMaxMillis:  current.OpenFlow.ReconnectMaxMillis,
		Socket:              proxySocket,
		Flows: []ovsconfig.Flow{
			{
				Name:     "bad-group",
				Priority: 100,
				Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
				Actions:  []ovsconfig.Action{{ID: 1, Name: "group", Argument: "999"}},
			},
		},
	}
	current = bad
	if err := mod.Reconcile(ctx, logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("expected errOpenFlowRejected for missing group 999, got %v", err)
	}
	checkPortMTU(t, current, "wan-a", 1500)

	afterRollbackCfg := readOVSNextCfg(t, ctx, sw.DatabaseSocket)
	for attempt := range 2 {
		clk.Advance(time.Hour)
		if err := mod.Reconcile(ctx, logger); !errors.Is(err, errOpenFlowRejected) {
			t.Fatalf(
				"repeated bad Reconcile #%d error = %v, want errOpenFlowRejected",
				attempt+1,
				err,
			)
		}
		if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != afterRollbackCfg {
			t.Fatalf(
				"repeated bad Reconcile #%d advanced next_cfg from %s to %s",
				attempt+1,
				afterRollbackCfg,
				got,
			)
		}
		checkPortMTU(t, current, "wan-a", 1500)
	}

	fixed := bad
	fixed.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: bad.OpenFlow.UpdateTimeoutMillis,
		ReconnectMaxMillis:  bad.OpenFlow.ReconnectMaxMillis,
		Socket:              proxySocket,
		Flows: []ovsconfig.Flow{
			{
				Name:     "forward",
				Priority: 102,
				Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
				Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "lan"}},
			},
		},
	}
	current = fixed
	if err := mod.Reconcile(ctx, logger); err != nil {
		t.Fatalf("Reconcile after fixing OpenFlow rule failed: %v", err)
	}
	checkPortMTU(t, current, "wan-a", 1600)
}

func TestRestorePreservesOpenFlowPortNumberAfterRejectedEdit(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			cfg := reconciliationBridge(t, sw, "br-ofport-rb")
			cfg.Ports = []ovsconfig.Port{
				{Name: "wan-a", Type: "internal", MTU: new(1500)},
				{
					Name: "vx0",
					Type: "vxlan",
					Options: []ovsconfig.Option{
						{Name: "key", Value: "42"},
						{Name: "remote_ip", Value: "192.0.2.1"},
					},
				},
			}
			if err := Setup(ctx, cfg, nil); err != nil {
				t.Fatal(err)
			}

			before := readTestInterface(t, ctx, cfg, "vx0")
			if before.OpenFlow == nil || *before.OpenFlow <= 0 {
				t.Fatalf("initial vx0 OpenFlow port = %v", before.OpenFlow)
			}

			priorPort := *before.OpenFlow

			// OVS rejects a vxlan interface missing remote_ip and assigns ofport=-1.
			bad := cfg
			bad.Ports = []ovsconfig.Port{
				{Name: "wan-a", Type: "internal", MTU: new(1500)},
				{
					Name:    "vx0",
					Type:    "vxlan",
					Options: []ovsconfig.Option{{Name: "key", Value: "42"}},
				},
			}
			if err := Setup(ctx, bad, nil); !errors.Is(err, errInterfaceRejected) {
				t.Fatalf("Setup error = %v, want errInterfaceRejected", err)
			}

			after := readTestInterface(t, ctx, cfg, "vx0")
			if after.OpenFlow == nil || *after.OpenFlow != priorPort {
				t.Fatalf(
					"vx0 OpenFlow port after rollback = %v, want %d",
					after.OpenFlow,
					priorPort,
				)
			}

			if after.OFPortRequest == nil || *after.OFPortRequest != priorPort {
				t.Fatalf(
					"vx0 OFPortRequest after rollback = %v, want %d",
					after.OFPortRequest,
					priorPort,
				)
			}

			// Later checks must accept the restored port number with or without ofport-request.
			if err := Setup(ctx, cfg, nil); err != nil {
				t.Fatalf("later Setup without ofport-request failed: %v", err)
			}

			cfg.Ports[1].OFPortRequest = new(priorPort)
			if err := Setup(ctx, cfg, nil); err != nil {
				t.Fatalf("later Setup with matching ofport-request failed: %v", err)
			}
		},
	)
}

func TestRestoreResetsLiveMTUWhenPriorMTURequestWasUnset(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			cfg := reconciliationBridge(t, sw, "br-unpinned-mtu")
			cfg.Ports = []ovsconfig.Port{
				{Name: "wan-unpinned", Type: "internal"},
			}
			if err := Setup(ctx, cfg, nil); err != nil {
				t.Fatal(err)
			}

			before := readTestInterface(t, ctx, cfg, "wan-unpinned")
			if before.MTURequest != nil || before.MTU == nil {
				t.Fatalf(
					"initial wan-unpinned MTU = (live=%v req=%v), want non-nil live and nil req",
					before.MTU,
					before.MTURequest,
				)
			}

			priorLiveMTU := *before.MTU
			updated := cfg
			updated.Ports = []ovsconfig.Port{
				{Name: "wan-unpinned", Type: "internal", MTU: new(1600)},
			}

			failure := errors.New("reject OpenFlow bundle")
			reject := func(
				_ context.Context,
				_ databaseClient,
				_ ovsconfig.Config,
				_ map[string]wanstate.MemberHealth,
			) error {
				return failure
			}
			if err := setupWithInstaller(
				ctx,
				updated,
				nil,
				false,
				reject,
			); !errors.Is(err, failure) {
				t.Fatalf("setupWithInstaller error = %v, want %v", err, failure)
			}

			after := readTestInterface(t, ctx, cfg, "wan-unpinned")
			if after.MTURequest != nil {
				t.Fatalf("wan-unpinned MTURequest after rollback = %v, want nil", after.MTURequest)
			}

			if after.MTU == nil || *after.MTU != priorLiveMTU {
				t.Fatalf(
					"wan-unpinned live MTU after rollback = %v, want %d",
					after.MTU,
					priorLiveMTU,
				)
			}
		},
	)
}

func TestNewBridgeFailureRemovesCreatedBridgeAndBacksOff(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			cfg := reconciliationBridge(t, sw, "br-new-fail")
			cfg.PortRetryMaxMillis = 25000
			cfg.Ports = []ovsconfig.Port{
				{Name: "wan-a", Type: "internal", MTU: new(1500)},
			}
			cfg.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:     "bad-group",
					Priority: 100,
					Match:    []ovsconfig.Match{{Field: "in_port", Value: "wan-a"}},
					Actions:  []ovsconfig.Action{{ID: 1, Name: "group", Argument: "999"}},
				},
			}

			if err := Setup(ctx, cfg, nil); !errors.Is(err, errOpenFlowRejected) {
				t.Fatalf("Setup error = %v, want errOpenFlowRejected", err)
			}

			bridges := runCommandWithTimeout(
				t,
				ctx,
				"ovs-vsctl",
				"--db=unix:"+sw.DatabaseSocket,
				"list-br",
			)
			if strings.Contains(bridges, "br-new-fail") {
				t.Fatalf("bridge br-new-fail was left in OVSDB after failed creation: %s", bridges)
			}
		},
	)
}

func runCommandWithTimeout(
	t *testing.T,
	parent context.Context,
	name string,
	args ...string,
) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}

	return string(out)
}
