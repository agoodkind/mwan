//go:build linux && cgo && netns

package ovs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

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

func startTableWatch(t *testing.T, settings ovsconfig.Config) *tableWatch {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	target := monitorTarget{
		database:     settings.Socket,
		bridge:       settings.Bridge,
		socket:       settings.OpenFlow.Socket,
		timeout:      time.Duration(settings.OpenFlow.UpdateTimeoutMillis) * time.Millisecond,
		translations: true,
	}
	started := make(chan *tableWatch, 1)
	done := make(chan error, 1)
	go func() { done <- target.listen(ctx, func(watch *tableWatch) { started <- watch }) }()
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
			watch := startTableWatch(t, settings)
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
			watch = startTableWatch(t, settings)
			check(251)
		},
	)
}
