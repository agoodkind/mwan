//go:build linux && cgo && netns

package ovs

// The installer runs after OVS applies the port MTU. The port must block
// traffic in both directions while the previous forwarding rules still match.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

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
	checkMTUState(t, config, 1600, false)
	socket := config.OpenFlow.Socket
	config.Ports[0].MTU = new(1500)
	config.OpenFlow.Flows[0].Priority++
	config.OpenFlow.Socket = socket + ".absent"
	if err := Setup(ctx, config, nil); err == nil {
		t.Fatal("setup accepted a live MTU change without an OpenFlow connection")
	}
	config.OpenFlow.Socket = socket
	checkMTUState(t, config, 1600, false)

	checkInterruptedRestore(t, config)

	loseReply := func(
		update context.Context,
		db databaseClient,
		settings ovsconfig.Config,
		health map[string]wanstate.MemberHealth,
	) error {
		if err := installOpenFlow(update, db, settings, health); err != nil {
			return err
		}

		return errMTUCommitUnknown
	}
	if err := setupWithInstaller(ctx, config, nil, loseReply); !errors.Is(
		err,
		errMTUCommitUnknown,
	) {
		t.Fatalf("expected an unknown bundle outcome, got %v", err)
	}
	checkMTUState(t, config, 1500, true)
	if err := Setup(ctx, config, nil); err != nil {
		t.Fatal(err)
	}
	checkMTUState(t, config, 1500, false)
	flows := runReconciliationOFCTL(t, config, "dump-flows")
	if !strings.Contains(flows, "priority=101") {
		t.Fatalf("OVS resumed forwarding without the new priority: %s", flows)
	}

	config.Ports[0].MTU = nil
	if err := Setup(ctx, config, nil); err != nil {
		t.Fatal(err)
	}
	if readTestInterface(t, ctx, config, "wan-a").MTURequest != nil {
		t.Fatal("OVS retained the old MTU request")
	}
}

func checkInterruptedRestore(t *testing.T, config ovsconfig.Config) {
	t.Helper()
	ctx := t.Context()
	socket := config.OpenFlow.Socket
	failure := errors.New("reject the update before the bundle commit")
	interruptRestore := true
	reject := func(
		_ context.Context,
		_ databaseClient,
		_ ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
	) error {
		checkMTUState(t, config, 1500, true)
		if interruptRestore {
			if err := os.Rename(socket, socket+".offline"); err != nil {
				t.Fatal(err)
			}
		}

		return failure
	}
	err := setupWithInstaller(ctx, config, nil, reject)
	if !errors.Is(err, failure) || !errors.Is(err, errMTUBlocked) {
		t.Fatalf("expected failed rule installation and port recovery, got %v", err)
	}
	checkMTUState(t, config, 1600, true)
	if err := os.Rename(socket+".offline", socket); err != nil {
		t.Fatal(err)
	}

	interruptRestore = false
	err = setupWithInstaller(ctx, config, nil, reject)
	if !errors.Is(err, failure) || errors.Is(err, errMTUBlocked) {
		t.Fatalf("expected the installer failure, got %v", err)
	}
	checkMTUState(t, config, 1600, false)
}

func checkMTUState(t *testing.T, config ovsconfig.Config, mtu int, blocked bool) {
	t.Helper()
	port := readTestInterface(t, t.Context(), config, "wan-a")
	if port.MTU == nil || *port.MTU != mtu || port.MTURequest == nil || *port.MTURequest != mtu {
		t.Fatalf("expected requested and effective MTU %d on wan-a", mtu)
	}
	for _, ingress := range []string{"wan-a", "lan", "wan-b"} {
		for _, state := range []string{"new", "est"} {
			flow := "in_port=" + ingress + ",tcp,ct_state=trk|" + state
			output, err := exec.CommandContext(
				t.Context(),
				"ovs-appctl",
				"ofproto/trace",
				config.Bridge,
				flow,
			).CombinedOutput()
			if err != nil {
				t.Fatalf("trace %s: %v: %s", flow, err, output)
			}
			_, action, found := strings.Cut(string(output), "Datapath actions: ")
			action = strings.TrimSpace(action)
			_, numberErr := strconv.ParseUint(action, 10, 32)
			wantDrop := blocked && ingress != "wan-b"
			if !found || (wantDrop && action != "drop") || (!wantDrop && numberErr != nil) {
				t.Fatalf(
					"unexpected result for %s with wan-a blocked=%t: %s",
					flow,
					blocked,
					output,
				)
			}
		}
	}
}
