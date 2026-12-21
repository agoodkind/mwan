//go:build cgo && netns

package ovs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/ovstest"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestPortBFDLifecycle(t *testing.T) {
	ovstest.Run(t, testPortBFDLifecycle)
}

func testPortBFDLifecycle(t *testing.T, sw *ovstest.Switch) {
	const name = "vx-bfd"

	ctx := t.Context()
	settings := reconciliationBridge(t, sw, "br-bfd")
	settings.Ports = []ovsconfig.Port{
		{
			Name: name,
			Type: "vxlan",
			Options: []ovsconfig.Option{
				{Name: "remote_ip", Value: "192.0.2.1"},
				{Name: "key", Value: "42"},
			},
			BFD: &ovsconfig.BFD{
				Connection: "isp-a",
				Timers: bfd.Timers{
					MinTxMillis: 100,
					MinRxMillis: 200,
					Multiplier:  4,
				},
			},
		},
		{Name: "other", Type: "internal", MTU: new(1500)},
	}
	health := make(map[string]wanstate.MemberHealth)
	apply := func() {
		t.Helper()
		if err := Setup(ctx, settings, health); err != nil {
			t.Fatal(err)
		}
	}
	vsctl := func(args ...string) string {
		t.Helper()
		cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		args = append([]string{"--db=unix:" + sw.DatabaseSocket, "--timeout=5"}, args...)
		output, err := exec.CommandContext(cmdCtx, "ovs-vsctl", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ovs-vsctl %v: %v: %s", args, err, output)
		}

		return string(output)
	}

	apply()
	read := func() interfaceRow { return readTestInterface(t, ctx, settings, name) }
	initial := read()
	want := map[string]string{"enable": "true", "min_tx": "100", "min_rx": "200", "mult": "4"}
	if !maps.Equal(initial.BFD, want) {
		t.Fatalf("initial BFD settings %v, want %v", initial.BFD, want)
	}

	vsctl("set", "Interface", name, "external_ids:site=west")
	settings.Ports[0].BFD = &ovsconfig.BFD{Connection: "isp-a"}
	settings.Ports[1].MTU = new(1600)
	apply()
	updated := read()
	if updated.UUID != initial.UUID ||
		!maps.Equal(updated.BFD, map[string]string{"enable": "true"}) {
		t.Fatalf("updating BFD did not restore the default timers in place: %+v", updated)
	}
	if portMTU := readTestInterface(t, ctx, settings, settings.Ports[1].Name).MTU; portMTU == nil ||
		*portMTU != 1600 {
		t.Fatalf("combined BFD and MTU update left MTU = %v, want 1600", portMTU)
	}
	revision := vsctl("get", "Open_vSwitch", ".", "next_cfg")
	apply()
	if next := vsctl("get", "Open_vSwitch", ".", "next_cfg"); next != revision {
		t.Fatalf("repeated BFD setup advanced next_cfg from %q to %q", revision, next)
	}

	settings.Ports[0].BFD = nil
	apply()
	cleared := read()
	if len(cleared.BFD) != 0 ||
		!maps.Equal(cleared.ExternalIDs, map[string]string{"site": "west"}) {
		t.Fatalf("removing BFD did not preserve unrelated interface metadata: %+v", cleared)
	}

	vsctl("set", "Interface", name, "bfd:enable=true", "bfd:min_rx=300")
	settings.Ports[0].Options[1].Value = "43"
	apply()
	settings.Ports[0].BFD = &ovsconfig.BFD{Connection: "isp-a"}
	if err := Setup(ctx, settings, health); !errors.Is(err, errBFDOwner) {
		t.Fatalf("expected external BFD owner conflict, got %v", err)
	}
	if current := read(); current.BFD["min_rx"] != "300" {
		t.Fatalf("mwan changed the external BFD settings: %v", current.BFD)
	}

	vsctl("clear", "Interface", name, "bfd")
	apply()
	if current := read(); current.UUID != initial.UUID || current.BFD["enable"] != "true" {
		t.Fatalf("could not enable BFD on the existing interface: %+v", current)
	}
}

func TestReconcileLeaseOperands(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			ctx := t.Context()
			const id = "uplink"
			socket := ovs.DatabaseSocket
			bridge := ovs.ManagementSocket("br-dhcp")
			config := ovsconfig.Config{
				Bridge:             "br-dhcp",
				DatapathType:       "netdev",
				Socket:             socket,
				TimeoutMillis:      5000,
				StatusPollMillis:   50,
				PortRetryMaxMillis: 300000,
				OpenFlow: &ovsconfig.OpenFlowConfig{
					UpdateTimeoutMillis: 2500,
					ReconnectMaxMillis:  1000,
					Socket:              bridge,
					Flows: []ovsconfig.Flow{
						{
							Name:     "delegation",
							Priority: 100,
							Match: []ovsconfig.Match{
								{Field: "ipv6"},
								{Field: "ipv6_dst", Value: "${dhcpv6-pd:uplink}"},
							},
							Actions: []ovsconfig.Action{
								{
									ID:       1,
									Name:     "set_field",
									Argument: "${dhcpv6-pd:uplink}->ipv6_src",
								},
							},
						},
						{Name: "permanent", Priority: 20},
					},
					Groups: []ovsconfig.Group{
						{
							ID:   1,
							Type: ovsconfig.GroupSelect,
							Buckets: []ovsconfig.Bucket{
								{
									ID: 1,
									Actions: []ovsconfig.Action{
										{
											ID:       1,
											Name:     "set_field",
											Argument: "${dhcpv4:uplink}->ip_src",
										},
										{ID: 2, Name: "output", Argument: "LOCAL"},
									},
								},
								{ID: 2, Actions: []ovsconfig.Action{{Name: "drop"}}},
							},
						},
					},
				},
			}
			t.Cleanup(func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				output, err := exec.CommandContext(
					cleanupCtx,
					"ovs-vsctl",
					"--db=unix:"+socket,
					"--if-exists",
					"del-br",
					config.Bridge,
				).CombinedOutput()
				if err != nil {
					t.Errorf("remove test bridge: %v: %s", err, output)
				}
			})

			loader := Loader(func() (ovsconfig.Config, error) {
				return cloneOVSConfig(config), nil
			})
			m, err := newModule(loader)
			if err != nil {
				t.Fatal(err)
			}

			clk := &fakeClock{now: time.Unix(1000, 0)}
			m.clock = clk
			store := wanstate.New()
			store.SetConnections([]interfaceintent.Connection{
				{ID: id, Name: "wan0", Owner: interfaceintent.OwnerMWAN},
			})

			requests := make(chan string, 16)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			env := testOVSEnv(logger, store, time.Minute)
			env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
			if err := m.Init(ctx, env); err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() {
				if shutdownErr := m.Shutdown(context.Background(), logger); shutdownErr != nil {
					t.Errorf("shutdown OVS module: %v", shutdownErr)
				}
			})

			read := func(command string) string {
				t.Helper()
				cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				output, err := exec.CommandContext(
					cmdCtx,
					"ovs-ofctl",
					"-O",
					"OpenFlow15",
					command,
					"unix:"+bridge,
				).CombinedOutput()
				if err != nil {
					t.Fatalf("read switch %s: %v: %s", command, err, output)
				}

				return string(output)
			}

			started := false
			check := func(match, action, label string) {
				t.Helper()
				if !started {
					waitForModuleApplied(t, ctx, m, logger, requests, label)
					started = true
				} else {
					err := waitForModuleResult(t, ctx, m, logger, requests, label)
					if err != nil {
						t.Fatalf("%s reconcile failed: %v", label, err)
					}
				}

				flows, buckets := read("dump-flows"), read("dump-groups")
				if !strings.Contains(flows, "priority=20 ") ||
					!strings.Contains(buckets, "bucket_id:2,") {
					t.Fatalf("missing independent entries: %s\n%s", flows, buckets)
				}

				expectedFlows := 0
				if match != "" {
					expectedFlows = 1
				}

				if strings.Count(flows, "priority=100,") != expectedFlows ||
					(match != "" && (!strings.Contains(flows, "ipv6_dst="+match) ||
						!strings.Contains(flows, "set_field:"+match+"->ipv6_src"))) {
					t.Fatalf("wanted prefix %q in installed flows: %s", match, flows)
				}

				if strings.Contains(buckets, "bucket_id:1,") != (action != "") ||
					!strings.Contains(buckets, action) {
					t.Fatalf("wanted address %q in installed buckets: %s", action, buckets)
				}
			}

			expires := clk.Now().Add(time.Hour)
			ipv4 := interfaceintent.Assignment{
				Kind:       interfaceintent.AssignmentDHCPv4,
				Value:      netip.MustParsePrefix("192.0.2.13/24"),
				Valid:      true,
				ValidUntil: &expires,
			}
			pd := interfaceintent.Assignment{
				Kind:       interfaceintent.AssignmentDHCPv6IAPD,
				Value:      netip.MustParsePrefix("2001:db8:10::/56"),
				Valid:      true,
				ValidUntil: &expires,
			}
			publish := func(family string, assignments ...interfaceintent.Assignment) {
				store.SetAssignment(id, family, "bound", "valid", assignments)
			}
			check("", "", "initial without leases")
			publish("ipv4", ipv4)
			publish("ipv6", pd, pd)
			check("2001:db8:10::/56", "192.0.2.13", "first leases")
			next := pd
			next.Value = netip.MustParsePrefix("2001:db8:20::/56")
			publish("ipv6", pd, next)
			check("", "192.0.2.13", "ambiguous IPv6 delegation")
			publish("ipv6", next)
			ipv4.Value = netip.MustParsePrefix("192.0.2.44/24")
			publish("ipv4", ipv4)
			check("2001:db8:20::/56", "192.0.2.44", "updated leases")
			publish("ipv4")
			check("2001:db8:20::/56", "", "removed IPv4 lease")
			clk.Advance(time.Hour)
			check("", "", "expired IPv6 delegation")
		},
	)
}

func TestLivePortRollbackUpdatesRealOpenFlowOnRestoredPortsAndRetriesOnSIGHUP(t *testing.T) {
	ovstest.Run(t, testLivePortRollbackUpdatesRealOpenFlowAndRetriesOnSIGHUP)
}

func testLivePortRollbackUpdatesRealOpenFlowAndRetriesOnSIGHUP(
	t *testing.T,
	sw *ovstest.Switch,
) {
	ctx := t.Context()
	var currentMu sync.Mutex
	current := reconciliationBridge(t, sw, "br-live-rb")
	current.PortRetryMaxMillis = 35000
	current.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "wan-b", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	current.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:      "primary-wan",
			Priority:  200,
			Condition: &ovsconfig.Condition{HealthyConnection: "wan-a"},
			Match: []ovsconfig.Match{
				{Field: "in_port", Value: "lan"},
				{Field: "ip", Value: ""},
			},
			Actions: []ovsconfig.Action{
				{ID: 1, Name: "set_field", Argument: "${dhcpv4:wan-a}->ip_src"},
				{ID: 2, Name: "output", Argument: "wan-a"},
			},
		},
		{
			Name:      "backup-wan",
			Priority:  100,
			Condition: &ovsconfig.Condition{UnhealthyConnection: "wan-a"},
			Match: []ovsconfig.Match{
				{Field: "in_port", Value: "lan"},
				{Field: "ip", Value: ""},
			},
			Actions: []ovsconfig.Action{
				{ID: 1, Name: "output", Argument: "wan-b"},
			},
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		currentMu.Lock()
		defer currentMu.Unlock()

		return cloneOVSConfig(current), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk
	var retryMu sync.Mutex
	var retryCh chan time.Time
	mod.retryAfter = func(time.Duration) (<-chan time.Time, func()) {
		ch := make(chan time.Time, 1)
		retryMu.Lock()
		retryCh = ch
		retryMu.Unlock()

		return ch, func() {}
	}

	store := wanstate.New()
	setTestDHCPv4Lease(store, "wan-a", "198.51.100.10")
	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {
			Verdict:   wanstate.HealthHealthy,
			V4Verdict: wanstate.HealthHealthy,
		},
	})

	recorder := new(ovsAlertRecorder)
	requests := make(chan string, 32)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, store, 10*time.Second)
	env.Alerts = controller.WrapNotifier(recorder)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	waitForModuleApplied(t, ctx, mod, logger, requests, "initial live bridge apply")

	wanARow := readTestInterface(t, ctx, current, "wan-a")
	wanBRow := readTestInterface(t, ctx, current, "wan-b")
	lanRow := readTestInterface(t, ctx, current, "lan")
	if wanARow.OFPortRequest != nil || wanBRow.OFPortRequest != nil || lanRow.OFPortRequest != nil {
		t.Fatalf(
			"initial dynamic ports pinned ofport_request: wan-a=%s wan-b=%s lan=%s",
			formatOptionalInt(wanARow.OFPortRequest),
			formatOptionalInt(wanBRow.OFPortRequest),
			formatOptionalInt(lanRow.OFPortRequest),
		)
	}

	wanAPort := *wanARow.OpenFlow
	wanBPort := *wanBRow.OpenFlow
	initialFlows := runReconciliationOFCTL(t, current, "dump-flows")
	if !strings.Contains(initialFlows, "198.51.100.10") {
		t.Fatalf("initial flows missing bound DHCPv4 lease 198.51.100.10: %s", initialFlows)
	}

	// Add a broken VXLAN port missing remote_ip so ovs-vswitchd rejects the port change.
	rejected := cloneOVSConfig(current)
	rejected.Ports = append(
		cloneOVSPorts(current.Ports),
		ovsconfig.Port{
			Name:    "vx-bad",
			Type:    "vxlan",
			Options: []ovsconfig.Option{{Name: "key", Value: "77"}},
		},
	)
	currentMu.Lock()
	current = rejected
	currentMu.Unlock()

	rollErr := waitForModuleResult(t, ctx, mod, logger, requests, "broken VXLAN port rollback")
	if !errors.Is(rollErr, errInterfaceRejected) {
		t.Fatalf("broken VXLAN port error = %v, want errInterfaceRejected", rollErr)
	}

	assertZeroForwardingImpact(t, rollErr)
	if _, ready := mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after live port rollback, want true")
	}

	// Verify vx-bad was removed and unmodified dynamic ports retained nil ofport_request.
	assertPortAbsentFromOVSDB(t, ctx, sw.DatabaseSocket, "vx-bad")
	for _, portName := range []string{"wan-a", "wan-b", "lan"} {
		row := readTestInterface(t, ctx, current, portName)
		if row.OFPortRequest != nil {
			t.Fatalf(
				"unmodified dynamic port %s got ofport_request=%s during rollback, want <nil>",
				portName,
				formatOptionalInt(row.OFPortRequest),
			)
		}
	}

	nextCfgAfterRollback := readOVSNextCfg(t, ctx, sw.DatabaseSocket)

	// Update DHCPv4 lease and WAN health during backoff; OpenFlow rules update without port edits.
	clk.Advance(2 * time.Second)
	setTestDHCPv4Lease(store, "wan-a", "198.51.100.88")
	leaseErr := waitForModuleResult(t, ctx, mod, logger, requests, "backoff lease rule update")
	if !errors.Is(leaseErr, errInterfaceRejected) {
		t.Fatalf("backoff lease update error = %v, want errInterfaceRejected", leaseErr)
	}

	assertZeroForwardingImpact(t, leaseErr)
	if got := readOVSNextCfg(t, ctx, sw.DatabaseSocket); got != nextCfgAfterRollback {
		t.Fatalf(
			"OpenFlow-only lease update mutated OVSDB next_cfg from %s to %s",
			nextCfgAfterRollback,
			got,
		)
	}

	leaseFlows := runReconciliationOFCTL(t, current, "dump-flows")
	if !strings.Contains(leaseFlows, "198.51.100.88") {
		t.Fatalf("backoff OpenFlow update did not install new lease 198.51.100.88: %s", leaseFlows)
	}

	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {
			Verdict:   wanstate.HealthUnhealthy,
			V4Verdict: wanstate.HealthUnhealthy,
		},
	})
	healthErr := waitForModuleResult(t, ctx, mod, logger, requests, "backoff health rule update")
	if !errors.Is(healthErr, errInterfaceRejected) {
		t.Fatalf("backoff health update error = %v, want errInterfaceRejected", healthErr)
	}

	assertZeroForwardingImpact(t, healthErr)
	failoverFlows := runReconciliationOFCTL(t, current, "dump-flows")
	wantBackupOut := fmt.Sprintf("output:%d", wanBPort)
	wantPrimaryOut := fmt.Sprintf("output:%d", wanAPort)
	if !strings.Contains(failoverFlows, wantBackupOut) &&
		!strings.Contains(failoverFlows, `output:"wan-b"`) {
		t.Fatalf("backoff health update did not enable wan-b flow: %s", failoverFlows)
	}

	if strings.Contains(failoverFlows, wantPrimaryOut) ||
		strings.Contains(failoverFlows, `output:"wan-a"`) {
		t.Fatalf("backoff health update left unhealthy wan-a flow installed: %s", failoverFlows)
	}

	// Test SIGHUP clearing rolledBack immediately when an external OpenFlow rejection clears.
	external := cloneOVSConfig(rejected)
	external.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1500)},
		{Name: "wan-b", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	badGroup := cloneOVSConfig(external)
	badGroup.OpenFlow.Flows = append(
		cloneOpenFlowConfig(external.OpenFlow).Flows,
		ovsconfig.Flow{
			Name:     "missing-group",
			Priority: 50,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: "lan"}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "group", Argument: "999"}},
		},
	)
	currentMu.Lock()
	current = badGroup
	currentMu.Unlock()

	groupRejErr := waitForModuleResult(t, ctx, mod, logger, requests, "missing group 999 rollback")
	if !errors.Is(groupRejErr, errOpenFlowRejected) {
		t.Fatalf("missing group error = %v, want errOpenFlowRejected", groupRejErr)
	}

	checkPortMTU(t, badGroup, "wan-a", 1600)

	// SIGHUP clears rolledBack so firing Reconfigure immediately retries without advancing clk.
	if err := mod.Reconfigure(ctx, loader); err != nil {
		t.Fatalf("Reconfigure on SIGHUP failed: %v", err)
	}

	retryAfterSIGHUP := waitForModuleResult(t, ctx, mod, logger, requests, "immediate SIGHUP retry")
	if !errors.Is(retryAfterSIGHUP, errOpenFlowRejected) {
		t.Fatalf("SIGHUP immediate retry error = %v, want errOpenFlowRejected", retryAfterSIGHUP)
	}

	// Also verify backoff timer expiry retries automatically when group 999 exists or config recovers.
	retryMu.Lock()
	armedCh := retryCh
	retryMu.Unlock()
	if armedCh == nil {
		t.Fatal("port rollback did not arm retryAfter timer")
	}

	clk.Advance(10 * time.Second)
	sendChannel(t, armedCh, clk.Now(), "real-OVS backoff retry timer")
	waitForRequestReason(t, requests, "retry rolled-back OVS port change", "real-OVS retry wakeup")
}

func TestRealOVSFastSwitchRestartReinstallsRules(t *testing.T) {
	ovstest.Run(t, testRealOVSFastSwitchRestartReinstallsRules)
}

func testRealOVSFastSwitchRestartReinstallsRules(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	cfg := reconciliationBridge(t, sw, "br-fast-restart")
	cfg.Ports = []ovsconfig.Port{
		{Name: "wan-a", Type: "internal", MTU: new(1600)},
		{Name: "lan", Type: "internal"},
	}
	cfg.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "fast-forward",
			Priority: 155,
			Match:    []ovsconfig.Match{{Field: "in_port", Value: "lan"}},
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "wan-a"}},
		},
	}

	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return cloneOVSConfig(cfg), nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	requests := make(chan string, 32)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, wanstate.New(), time.Hour)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	waitForModuleApplied(t, ctx, mod, logger, requests, "initial fast-restart bridge setup")

	const foreignCookie = "cookie=0x4321"
	runReconciliationOFCTL(t, cfg, "add-flow", foreignCookie+",table=9,priority=10,actions=drop")
	if before := runReconciliationOFCTL(t, cfg, "dump-flows"); !strings.Contains(
		before,
		"priority=155",
	) || !strings.Contains(before, foreignCookie) {
		t.Fatalf("unexpected flows before fast switch restart: %s", before)
	}

	// Stop and immediately restart ovs-vswitchd before invoking mod.Reconcile.
	drainRequestReasons(requests)
	sw.StopSwitch(t)
	waitForRequestReason(
		t,
		requests,
		"OpenFlow monitor disconnected",
		"fast restart monitor disconnect",
	)
	sw.StartSwitch(t)
	waitForRequestReason(
		t,
		requests,
		"OpenFlow monitor connected",
		"fast restart monitor reconnect",
	)

	// Drive reconciliation after the monitor has already reconnected to the empty switch.
	waitForModuleApplied(t, ctx, mod, logger, requests, "post-fast-restart rule reinstall")

	after := runReconciliationOFCTL(t, cfg, "dump-flows")
	if strings.Contains(after, foreignCookie) {
		t.Fatalf("restarted ovs-vswitchd retained unowned sentinel flow: %s", after)
	}

	if !strings.Contains(after, "priority=155") {
		t.Fatalf("fast switch restart did not reinstall priority=155 rule: %s", after)
	}
}

func assertPortAbsentFromOVSDB(
	t *testing.T,
	ctx context.Context,
	socket string,
	portName string,
) {
	t.Helper()

	db, err := connect(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	row := portRow{Name: portName}
	if getErr := db.Get(ctx, &row); !errors.Is(getErr, client.ErrNotFound) {
		t.Fatalf("port %q remained in OVSDB after rollback: err=%v", portName, getErr)
	}
}

func TestRequestedPortNumbers(t *testing.T) {
	ovstest.Run(t, testRequestedPortNumbers)
}

func testRequestedPortNumbers(t *testing.T, sw *ovstest.Switch) {
	ctx := t.Context()
	settings := reconciliationBridge(t, sw, "number-test")
	settings.OpenFlow = nil
	settings.Ports = []ovsconfig.Port{
		{Name: "dynamic", Type: "internal"},
		{Name: "fixed", Type: "internal", OFPortRequest: new(42)},
	}

	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	fixed := readTestInterface(t, ctx, settings, "fixed")
	dynamic := readTestInterface(t, ctx, settings, "dynamic")
	if fixed.OFPortRequest == nil || *fixed.OFPortRequest != 42 || fixed.OpenFlow == nil ||
		*fixed.OpenFlow != 42 {
		t.Fatal("OVS did not assign requested port 42")
	}

	if dynamic.OFPortRequest != nil || dynamic.OpenFlow == nil || *dynamic.OpenFlow <= 0 {
		t.Fatal("OVS did not assign the automatic port number")
	}

	settings.Ports[0].MTU = new(1600)
	settings.Ports[1].OFPortRequest = new(43)
	if err := Setup(ctx, settings, nil); !errors.Is(err, errRenumber) {
		t.Fatalf("expected live renumbering rejection, got %v", err)
	}

	settings.Ports[1].OFPortRequest = new(42)
	settings.Ports = append(
		settings.Ports,
		ovsconfig.Port{
			Name:          "additional",
			Type:          "internal",
			OFPortRequest: dynamic.OpenFlow,
		},
	)
	if err := Setup(ctx, settings, nil); !errors.Is(err, errPortNumber) {
		t.Fatalf("expected conflict with automatic assignment, got %v", err)
	}

	unchanged := readTestInterface(t, ctx, settings, "dynamic")
	if unchanged.MTURequest != nil || unchanged.OpenFlow == nil ||
		*unchanged.OpenFlow != *dynamic.OpenFlow {
		t.Fatal("a rejected change altered the dynamic port")
	}

	settings.Ports[2].OFPortRequest = new(44)
	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	settings.Ports[1].OFPortRequest = nil
	settings.Ports[1].MTU = new(1600)
	if err := Setup(ctx, settings, nil); err != nil {
		t.Fatal(err)
	}

	retained := readTestInterface(t, ctx, settings, "fixed")
	if retained.UUID != fixed.UUID || retained.OFPortRequest == nil ||
		*retained.OFPortRequest != 42 ||
		retained.OpenFlow == nil ||
		*retained.OpenFlow != 42 {
		t.Fatal("omitting the request changed the live port number")
	}

	other := reconciliationBridge(t, sw, "another-bridge")
	other.Ports = []ovsconfig.Port{{Name: "other", Type: "internal", OFPortRequest: new(42)}}
	other.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "by-name",
			Priority: 100,
			Actions:  []ovsconfig.Action{{ID: 1, Name: "output", Argument: "other"}},
		},
	}
	if err := Setup(ctx, other, nil); err != nil {
		t.Fatal(err)
	}

	if flows := runReconciliationOFCTL(t, other, "dump-flows"); !strings.Contains(
		flows,
		"actions=output:42",
	) {
		t.Fatalf("named output did not use port 42: %s", flows)
	}
}

func TestRetryFailedPortAttachment(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			settings := reconciliationBridge(t, sw, "retry-bridge")
			settings.Ports = []ovsconfig.Port{
				{
					Name:          "retry",
					Type:          "invalid-port-type",
					OFPortRequest: new(47),
					MTU:           new(1600),
				},
			}
			if err := Setup(ctx, settings, nil); !errors.Is(err, errInterfaceRejected) {
				t.Fatalf("expected rejected attachment, got %v", err)
			}

			settings.Ports[0].Type = "internal"
			if err := Setup(ctx, settings, nil); err != nil {
				t.Fatal(err)
			}
			device := readTestInterface(t, ctx, settings, "retry")
			if device.OpenFlow == nil || *device.OpenFlow != 47 || device.MTU == nil ||
				*device.MTU != 1600 {
				t.Fatal("OVS did not attach port 47 with MTU 1600")
			}
		},
	)
}
