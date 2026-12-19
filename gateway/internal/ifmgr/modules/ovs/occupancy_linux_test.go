//go:build linux && cgo && netns

package ovs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/ovstest"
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
	target := monitorTarget{
		database:     settings.Socket,
		bridge:       settings.Bridge,
		socket:       settings.OpenFlow.Socket,
		timeout:      time.Duration(settings.OpenFlow.UpdateTimeoutMillis) * time.Millisecond,
		translations: true,
		bfd:          false,
	}
	started := make(chan *tableWatch, 1)
	done := make(chan error, 1)
	go func() {
		done <- target.listen(ctx, func(watch *tableWatch) { started <- watch }, request)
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
					Match:      []ovsconfig.Match{{Field: "ipv6"}},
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
				if err := setupWithInstaller(ctx, settings, nil, false, watch.install); err != nil {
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
			state, err := watch.checkpoint(ctx)
			if err != nil || !state.verified || state.tables[6] != 1 {
				t.Fatalf(
					"learned table not tracked: verified %t, occupied %d, error %v",
					state.verified,
					state.tables[6],
					err,
				)
			}
			check(253)
			duringRead := func(rule string, table uint8, managedOnly bool, expected error) {
				t.Helper()

				err := withSwitch(
					ctx,
					settings.OpenFlow.Socket,
					watch.bridge,
					func(conn net.Conn, installed *installedEntries) error {
						installed.watch = watch
						reader := &changeDuringRead{
							Conn: conn,
							change: func() {
								runReconciliationOFCTL(t, settings, "add-flow", rule)
							},
						}
						if err := installed.readTranslationFlows(
							ctx,
							reader,
							settings.OpenFlow.Flows,
						); err != nil {
							return err
						}
						if installed.references[table] == 0 ||
							installed.managedOnly != managedOnly {
							t.Fatalf(
								"table %d reservation=%d managed-only=%t",
								table,
								installed.references[table],
								installed.managedOnly,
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
				if err := setupWithInstaller(ctx, settings, nil, false, watch.install); !errors.Is(
					err,
					errForeignFlow,
				) {
					t.Fatalf("table %d: expected foreign conflict, got %v", table, err)
				}
				row := runReconciliationOFCTL(t, settings, "dump-flows", "cookie=0x7b/-1")
				if !strings.Contains(row, "actions=drop") {
					t.Fatalf("foreign rule changed: %s", row)
				}
				runReconciliationOFCTL(t, settings, "del-flows", "cookie=0x7b/-1")
				check(253)
			}
			if err := watch.conn.Close(); err != nil {
				t.Fatal(err)
			}
			<-watch.done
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
			Match:      []ovsconfig.Match{{Field: "ipv6"}},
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
	if err := setupWithInstaller(ctx, settings, nil, false, watch.install); err != nil {
		t.Fatal(err)
	}

	removalConn := openRemovalMonitor(t, ctx, settings.OpenFlow.Socket, watch.bridge, 2)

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
		state, err := watch.checkpoint(addedCtx)
		if err != nil {
			t.Fatal(err)
		}

		if state.tables[2] == 1 {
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
		watch.bridge,
		func(conn net.Conn, installed *installedEntries) error {
			installed.watch = watch
			reader := &changeDuringRead{
				Conn: conn,
				change: func() {
					waitCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
					defer cancelWait()
					waitForTableRemoval(t, waitCtx, removalConn, 2)
					if _, err := watch.checkpoint(waitCtx); err != nil {
						t.Fatalf("checkpoint after learned flow timeout: %v", err)
					}
				},
			}
			if err := installed.readTranslationFlows(
				ctx,
				reader,
				settings.OpenFlow.Flows,
			); err != nil {
				return err
			}

			if installed.references[2] == 0 {
				t.Fatalf("table 2 lost reservation after learned flow timeout")
			}

			return nil
		},
	)
	if err != nil {
		t.Fatalf("readTranslationFlows returned %v after learned flow timeout", err)
	}

	if err := setupWithInstaller(ctx, settings, nil, false, watch.install); err != nil {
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
