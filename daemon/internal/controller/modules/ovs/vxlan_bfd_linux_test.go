//go:build linux && cgo && netns

package ovs

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/ovstest"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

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
			Name:      "primary",
			Priority:  100,
			Condition: &ovsconfig.Condition{HealthyConnection: "isp-a"},
			Actions:   []ovsconfig.Action{{ID: 1, Name: "output", Argument: "vx-local"}},
		},
		{
			Name:      "backup",
			Priority:  90,
			Condition: &ovsconfig.Condition{HealthyConnection: "isp-c"},
			Actions:   []ovsconfig.Action{{ID: 1, Name: "output", Argument: "LOCAL"}},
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
