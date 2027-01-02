//go:build cgo && netns

package ovs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/libovs"
	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

type changeDuringRead struct {
	net.Conn
	change func()
}

func (conn *changeDuringRead) Read(data []byte) (int, error) {
	if conn.change != nil {
		conn.change()
		conn.change = nil
	}

	return conn.Conn.Read(data)
}

func startTableWatch(
	t *testing.T,
	settings ovsconfig.Config,
	request func(string),
) *tableWatch {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	dbSocket := settings.Socket
	target := monitorTarget{
		Bridge:       settings.Bridge,
		Socket:       settings.OpenFlow.Socket,
		Timeout:      time.Duration(settings.OpenFlow.UpdateTimeoutMillis) * time.Millisecond,
		Translations: true,
		BFD:          false,
		Parser:       libovs.New(),
		ConnectDB: func(dbCtx context.Context) (monitorDB, error) {
			return ovsdb.Connect(dbCtx, dbSocket)
		},
	}
	started := make(chan *tableWatch, 1)
	done := make(chan error, 1)
	go func() {
		done <- target.Listen(ctx, func(watch *tableWatch) { started <- watch }, request)
	}()
	select {
	case watch := <-started:
		t.Cleanup(func() { cancel(); <-done })
		return watch
	case err := <-done:
		cancel()
		t.Fatalf("start table monitor: %v", err)
		return nil
	}
}

func TestTranslationWatch(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			settings := reconciliationBridge(t, sw, "br-tracked")
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:       "forward",
					Connection: "isp",
					Priority:   100,
					Match:      &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
				},
			}
			settings.OpenFlow.Mappings = map[string]config.NPTv6Translation{
				"isp": {
					InternalPrefix: netip.MustParsePrefix("fd00:12:34::/48"),
					ExternalSource: config.PrefixDelegated,
				},
			}
			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}
			watch := startTableWatch(t, settings, nil)
			check := func(table int) {
				t.Helper()
				if err := setupWithInstaller(
					ctx,
					settings,
					nil,
					false,
					installWithWatch(watch),
				); err != nil {
					t.Fatal(err)
				}
				data := runReconciliationOFCTL(
					t,
					settings,
					"dump-flows",
					fmt.Sprintf("cookie=%#x/-1", mwanFlowCookie),
				)
				if !strings.Contains(data, fmt.Sprintf("table=%d,", table)) {
					t.Fatalf("expected NPTv6 helper in table %d: %s", table, data)
				}
			}
			check(253)
			runReconciliationOFCTL(
				t,
				settings,
				"add-flow",
				"cookie=0,table=6,priority=100,ip,actions=set_field:2->reg0",
			)
			state, err := watch.Checkpoint(ctx)
			if err != nil || !state.Verified() || state.Tables()[6] != 1 {
				t.Fatalf(
					"learned table not tracked: verified %t, occupied %d, error %v",
					state.Verified(),
					state.Tables()[6],
					err,
				)
			}
			check(253)
			duringRead := func(rule string, table uint8, managedOnly bool, expected error) {
				t.Helper()

				err := withSwitch(
					ctx,
					settings.OpenFlow.Socket,
					watch.Bridge(),
					func(conn net.Conn, installed *installedEntries) error {
						installed.SetWatch(watch)
						reader := &changeDuringRead{
							Conn: conn,
							change: func() {
								runReconciliationOFCTL(t, settings, "add-flow", rule)
							},
						}
						if err := installed.ReadTranslationFlows(
							ctx,
							libovs.New(),
							reader,
							settings.OpenFlow.Flows,
						); err != nil {
							return err
						}
						if installed.References()[table] == 0 ||
							installed.ManagedOnly() != managedOnly {
							t.Fatalf(
								"table %d reservation=%d managed-only=%t",
								table,
								installed.References()[table],
								installed.ManagedOnly(),
							)
						}

						return nil
					},
				)
				if !errors.Is(err, expected) {
					t.Fatalf("readback returned %v, want %v", err, expected)
				}
			}
			duringRead("cookie=0,table=6,priority=110,udp,actions=drop", 6, true, nil)
			duringRead("cookie=0x7b,table=253,priority=90,ip,actions=drop", 253, false, nil)
			check(252)
			duringRead("cookie=0,table=6,priority=120,tcp,actions=resubmit(,252)", 252, false, nil)
			duringRead(
				"cookie=0x7b,table=249,priority=90,ip,actions=drop",
				249,
				false,
				errTableChange,
			)
			runReconciliationOFCTL(t, settings, "del-flows", "cookie=0x7b/-1,table=249")
			check(251)
			runReconciliationOFCTL(t, settings, "mod-flows", "table=6,tcp,actions=resubmit(,251)")
			check(252)
			runReconciliationOFCTL(t, settings, "del-flows", "cookie=0x7b/-1,table=253")
			runReconciliationOFCTL(t, settings, "del-flows", "table=6")
			check(253)
			check(253)
			runReconciliationOFCTL(
				t,
				settings,
				"add-flow",
				"cookie=0x7b,table=0,priority=10,ip,actions=resubmit(,253)",
			)
			check(252)
			runReconciliationOFCTL(t, settings, "del-flows", "cookie=0x7b/-1")
			check(253)
			for _, table := range []uint8{0, 17} {
				settings.OpenFlow.Flows[0].Table = table
				selector := fmt.Sprintf(
					"cookie=0x7b,table=%d,priority=100,ipv6,actions=drop",
					table,
				)
				runReconciliationOFCTL(t, settings, "add-flow", selector)
				if err := setupWithInstaller(
					ctx,
					settings,
					nil,
					false,
					installWithWatch(watch),
				); !errors.Is(err, errForeignFlow) {
					t.Fatalf("table %d: expected foreign conflict, got %v", table, err)
				}
				row := runReconciliationOFCTL(t, settings, "dump-flows", "cookie=0x7b/-1")
				if !strings.Contains(row, "actions=drop") {
					t.Fatalf("foreign rule changed: %s", row)
				}
				runReconciliationOFCTL(t, settings, "del-flows", "cookie=0x7b/-1")
				check(253)
			}
			if err := watch.Close(); err != nil {
				t.Fatal(err)
			}
			<-watch.Done()
			runReconciliationOFCTL(
				t,
				settings,
				"add-flow",
				"cookie=0x9,table=253,priority=20,ip,actions=resubmit(,252)",
			)
			watch = startTableWatch(t, settings, nil)
			check(251)
		},
	)
}

func TestLearnedFlowTimeoutDuringRead(t *testing.T) {
	ovstest.Run(t, testLearnedFlowTimeoutDuringRead)
}

func testLearnedFlowTimeoutDuringRead(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	settings := reconciliationBridge(t, sw, "br-learn")
	settings.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:       "forward",
			Connection: "isp",
			Priority:   100,
			Match:      &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
		},
	}
	settings.OpenFlow.Mappings = map[string]config.NPTv6Translation{
		"isp": {
			InternalPrefix: netip.MustParsePrefix("fd00:12:34::/48"),
			ExternalSource: config.PrefixDelegated,
		},
	}
	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	requested := make(chan string, 16)
	watch := startTableWatch(
		t,
		settings,
		func(reason string) {
			select {
			case requested <- reason:
			default:
			}
		},
	)
	if err := setupWithInstaller(ctx, settings, nil, false, installWithWatch(watch)); err != nil {
		t.Fatal(err)
	}

	removalConn := openRemovalMonitor(t, ctx, settings.OpenFlow.Socket, watch.Bridge(), 2)

	runReconciliationOFCTL(
		t,
		settings,
		"add-flow",
		"cookie=0x7b,table=0,priority=50,eth_type=0x88b5,actions=learn(table=2,hard_timeout=1,priority=100,NXM_OF_ETH_SRC[]=NXM_OF_ETH_SRC[],output:NXM_OF_IN_PORT[])",
	)
	frame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
	packet := "in_port=LOCAL,packet=" + frame + ",actions=resubmit(,0)"
	runReconciliationOFCTL(t, settings, "packet-out", packet)

	learned := runReconciliationOFCTL(t, settings, "dump-flows", "table=2")
	if !strings.Contains(learned, "priority=100") {
		t.Fatalf("learned flow absent from table 2: %s", learned)
	}

	addedCtx, cancelAdded := context.WithTimeout(ctx, 5*time.Second)
	defer cancelAdded()
	for {
		state, err := watch.Checkpoint(addedCtx)
		if err != nil {
			t.Fatal(err)
		}

		if state.Tables()[2] == 1 {
			break
		}

		select {
		case <-addedCtx.Done():
			t.Fatalf("table watch did not observe learned flow in table 2: %+v", state)
		case <-requested:
		}
	}

	err := withSwitch(
		ctx,
		settings.OpenFlow.Socket,
		watch.Bridge(),
		func(conn net.Conn, installed *installedEntries) error {
			installed.SetWatch(watch)
			reader := &changeDuringRead{
				Conn: conn,
				change: func() {
					waitCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
					defer cancelWait()
					waitForTableRemoval(t, waitCtx, removalConn, 2)
					if _, err := watch.Checkpoint(waitCtx); err != nil {
						t.Fatalf("checkpoint after learned flow timeout: %v", err)
					}
				},
			}
			if err := installed.ReadTranslationFlows(
				ctx,
				libovs.New(),
				reader,
				settings.OpenFlow.Flows,
			); err != nil {
				return err
			}

			if installed.References()[2] == 0 {
				t.Fatalf("table 2 lost reservation after learned flow timeout")
			}

			return nil
		},
	)
	if err != nil {
		t.Fatalf("readTranslationFlows returned %v after learned flow timeout", err)
	}

	if err := setupWithInstaller(ctx, settings, nil, false, installWithWatch(watch)); err != nil {
		t.Fatalf("Setup failed after learned flow timeout: %v", err)
	}
}

func openRemovalMonitor(
	t *testing.T,
	ctx context.Context,
	socket string,
	datapathID string,
	table uint8,
) net.Conn {
	t.Helper()
	setupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(setupCtx, "unix", socket)
	if err != nil {
		t.Fatalf("dial removal monitor: %v", err)
	}

	t.Cleanup(func() { _ = conn.Close() })
	if err := checkOpenFlowBridge(setupCtx, conn, datapathID, new([256]byte)); err != nil {
		t.Fatalf("handshake removal monitor: %v", err)
	}

	request := openflow15.NewFlowMonitorRequest(2)
	request.OutPort = openflow15.P_ANY
	request.OutGroup = openflow15.OFPG_ANY
	request.TableId = table
	request.Flags = openflow15.FMF_REMOVED
	if err := readDescriptions(
		setupCtx,
		conn,
		openflow15.MultipartType_FlowMonitor,
		request,
		flowUpdateLength,
		func([]byte) error { return errFlowDescription },
	); err != nil {
		t.Fatalf("subscribe removal monitor: %v", err)
	}

	return conn
}

func waitForTableRemoval(t *testing.T, ctx context.Context, conn net.Conn, table uint8) {
	t.Helper()
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatalf("set removal monitor deadline: %v", err)
		}

		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	for {
		header, frame, err := readOpenFlow(ctx, conn)
		if err != nil {
			t.Fatalf("wait for removal in table %d: %v", table, err)
		}

		if header.Type == openflow15.Type_EchoRequest {
			frame[1] = openflow15.Type_EchoReply
			if err := writeOpenFlow(ctx, conn, frame); err != nil {
				t.Fatalf("reply echo on removal monitor: %v", err)
			}

			continue
		}

		if header.Type != openflow15.Type_MultiPartReply {
			continue
		}

		removed := false
		err = visitDescriptions(
			frame,
			openflow15.MultipartType_FlowMonitor,
			flowUpdateLength,
			func(record []byte) error {
				if binary.BigEndian.Uint16(record[flowUpdateEvent:]) == openflow15.FME_REMOVED &&
					record[flowUpdateTable] == table {
					removed = true
				}

				return nil
			},
		)
		if err != nil {
			t.Fatalf("parse removal monitor reply: %v", err)
		}

		if removed {
			return
		}
	}
}

func TestVXLANBFDForwarding(t *testing.T) {
	ovstest.Run(t, testVXLANBFDForwarding)
}

func testVXLANBFDForwarding(t *testing.T, local *ovstest.Switch) {
	peer := bfdPeer(t, local)
	configureBFDUnderlay(t, "local-wire", "192.0.2.1/30")
	settings := reconciliationBridge(t, local, "br-bfd")
	settings.Ports = []ovsconfig.Port{
		{
			Name: "vx-local",
			Type: "vxlan",
			Options: []ovsconfig.Option{
				{Name: "local_ip", Value: "192.0.2.1"},
				{Name: "remote_ip", Value: "192.0.2.2"},
				{Name: "key", Value: "42"},
			},
			BFD: &ovsconfig.BFD{
				Connection: "isp-a",
				Timers: bfd.Timers{
					MinRxMillis: 100,
					MinTxMillis: 100,
					Multiplier:  3,
				},
			},
		},
	}
	settings.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "primary",
			Priority: 100,
			Condition: &ovsconfig.Condition{
				Family:            ovsconfig.ConditionFamilyAny,
				HealthyConnection: "isp-a",
			},
			Actions: []ovsconfig.Action{{ID: 1, Output: "vx-local"}},
		},
		{
			Name:     "backup",
			Priority: 90,
			Condition: &ovsconfig.Condition{
				Family:            ovsconfig.ConditionFamilyAny,
				HealthyConnection: "isp-c",
			},
			Actions: []ovsconfig.Action{{ID: 1, Output: "LOCAL"}},
		},
	}

	ctx := t.Context()
	log := slog.New(slog.DiscardHandler)
	store := wanstate.New()
	request := make(chan string, 32)
	instance, err := newModule(Loader(func() (ovsconfig.Config, error) { return settings, nil }))
	if err != nil {
		t.Fatal(err)
	}
	err = instance.Init(
		ctx,
		&controller.Env{
			Log:               log,
			LiveState:         store,
			ReconcileInterval: time.Minute,
			RequestReconcile: func(reason string) {
				select {
				case request <- reason:
				default:
				}
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := instance.Shutdown(ctx, log); err != nil {
			t.Error(err)
		}
	}()
	await := func(reason string) {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case got := <-request:
				if got == reason {
					return
				}
			case <-timer.C:
				t.Fatalf("missing reconciliation request for %q", reason)
			}
		}
	}
	reconcileUntilApplied := func() {
		t.Helper()
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			err := instance.Reconcile(ctx, log)
			if err != nil && !errors.Is(err, errApplyPending) {
				t.Fatal(err)
			}

			if err == nil && instance.workerIdle() {
				if _, ok := instance.OpenFlowApplied(); ok {
					return
				}
			}

			select {
			case <-request:
			case <-timer.C:
				t.Fatal("timed out waiting for OVS worker reconciliation to apply")
			}
		}
	}
	health := func(verdict wanstate.Health) {
		store.SetHealth(map[string]wanstate.MemberHealth{
			"isp-a": {Verdict: verdict},
			"isp-c": {Verdict: wanstate.HealthHealthy},
		})
	}
	check := func(probe wanstate.Health, primary bool) {
		t.Helper()
		reconcileUntilApplied()
		applied, ok := instance.OpenFlowApplied()
		want := wanstate.HealthUnhealthy
		if primary {
			want = wanstate.HealthHealthy
		}
		if !ok || applied["isp-a"].Verdict != want ||
			applied["isp-c"].Verdict != wanstate.HealthHealthy {
			t.Fatalf(
				"expected applied ISP A %s with ISP C healthy, got %v, ready=%t",
				want,
				applied,
				ok,
			)
		}
		if got := store.Snapshot().Health["isp-a"].Verdict; got != probe {
			t.Fatalf("OVS changed ISP A probe verdict from %s to %s", probe, got)
		}
		flows := runReconciliationOFCTL(t, settings, "dump-flows")
		if strings.Contains(flows, "priority=100 ") != primary ||
			!strings.Contains(flows, "priority=90 ") {
			t.Fatalf("expected primary=%t and backup present: %s", primary, flows)
		}
	}
	wait := func(state string, forwarding bool) {
		t.Helper()
		bfdCommand(
			t,
			"ovs-vsctl",
			"--timeout=8",
			"wait-until",
			"Interface",
			"vx-local",
			"bfd_status:state="+state,
			"bfd_status:forwarding="+strconv.FormatBool(forwarding),
		)
	}
	change := func(setting, state string, forwarding bool) {
		t.Helper()
		bfdCommand(
			t,
			"ovs-vsctl",
			"--timeout=5",
			"--db=unix:"+peer.DatabaseSocket,
			"set",
			"Interface",
			"vx-peer",
			"bfd:"+setting,
		)
		wait(state, forwarding)
		await("OVS BFD forwarding changed")
		check(wanstate.HealthHealthy, forwarding)
	}

	health(wanstate.HealthHealthy)
	reconcileUntilApplied()
	wait("down", false)
	check(wanstate.HealthHealthy, false)
	change("enable=true", "up", true)
	// The tunnel still works when the independent Internet probe fails.
	health(wanstate.HealthUnhealthy)
	check(wanstate.HealthUnhealthy, false)
	wait("up", true)
	health(wanstate.HealthHealthy)
	check(wanstate.HealthHealthy, true)
	// The remote peer can report an upstream fault without ending the BFD session.
	change("cpath_down=true", "up", false)
	change("cpath_down=false", "up", true)
	change("enable=false", "down", false)
	if link := bfdCommand(t, "ip", "link", "show", "local-wire"); !strings.Contains(
		link,
		"LOWER_UP",
	) {
		t.Fatalf("underlay lost carrier: %s", link)
	}
	change("enable=true", "up", true)
}

const bfdCommandTimeout = 15 * time.Second

func bfdCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), bfdCommandTimeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, output)
	}

	return strings.TrimSpace(string(output))
}

func configureBFDUnderlay(t *testing.T, device, address string) {
	t.Helper()
	bfdCommand(t, "ip", "link", "set", device, "up")
	bfdCommand(
		t,
		"ovs-vsctl",
		"--timeout=5",
		"add-br",
		"underlay",
		"--",
		"set",
		"Bridge",
		"underlay",
		"datapath_type=netdev",
		"--",
		"add-port",
		"underlay",
		device,
	)
	bfdCommand(t, "ip", "link", "set", "underlay", "up")
	bfdCommand(t, "ip", "addr", "add", address, "dev", "underlay")
}

// Each switch needs its own routing table for the two fixed VXLAN endpoints.
func bfdPeer(t *testing.T, local *ovstest.Switch) *ovstest.Switch {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	remote, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	defer func() {
		if err := netns.Set(home); err != nil {
			t.Fatal(err)
		}
	}()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: "peer-wire"},
		PeerName:      "local-wire",
		PeerNamespace: netlink.NsFd(int(home)),
	}); err != nil {
		t.Fatal(err)
	}
	var peer *ovstest.Switch
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			peer = sw
			configureBFDUnderlay(t, "peer-wire", "192.0.2.2/30")
			bfdCommand(
				t,
				"ovs-vsctl",
				"--timeout=5",
				"add-br",
				"br-peer",
				"--",
				"set",
				"Bridge",
				"br-peer",
				"datapath_type=netdev",
				"--",
				"add-port",
				"br-peer",
				"vx-peer",
				"--",
				"set",
				"Interface",
				"vx-peer",
				"type=vxlan",
				"options:key=42",
				"options:local_ip=192.0.2.2",
				"options:remote_ip=192.0.2.1",
				"bfd:min_rx=100",
				"bfd:min_tx=100",
			)
		},
	)
	t.Setenv("OVS_RUNDIR", local.Dir)
	return peer
}
