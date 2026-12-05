//go:build linux && cgo && ovs

package ovs

// The installer reconciles a disposable OVS bridge through its management
// socket. A packet increments a rule counter before a bucket update. A second
// bridge checks that NPTv6 avoids tables occupied or referenced by foreign flows.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

func TestInstallGroupChangePreservesCounters(t *testing.T) {
	settings := reconciliationBridge(t, "br-reconcile")
	flow := ovsconfig.Flow{
		Name:     "forward",
		Priority: 100,
		Actions:  []ovsconfig.Action{{ID: 1, Name: "group", Argument: "1"}},
	}
	settings.OpenFlow.Flows = []ovsconfig.Flow{flow}
	settings.OpenFlow.Groups = []ovsconfig.Group{
		{
			ID:   1,
			Type: ovsconfig.GroupIndirect,
			Buckets: []ovsconfig.Bucket{
				{
					ID:      1,
					Actions: []ovsconfig.Action{{ID: 1, Name: "output", Argument: "LOCAL"}},
				},
			},
		},
	}
	if err := Setup(t.Context(), settings, nil); err != nil {
		t.Fatal(err)
	}

	frame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
	packet := "in_port=LOCAL,packet=" + frame + ",actions=resubmit(,0)"
	runReconciliationOFCTL(t, settings, "packet-out", packet)
	before := reconciliationCounter(t, settings, flow.Cookie())
	if before == 0 {
		t.Fatal("the packet did not increment the installed flow counter")
	}

	settings.OpenFlow.Groups[0].Buckets[0].Actions = []ovsconfig.Action{{ID: 1, Name: "drop"}}
	if err := Setup(t.Context(), settings, nil); err != nil {
		t.Fatal(err)
	}

	groups := runReconciliationOFCTL(t, settings, "dump-groups")
	if !strings.Contains(groups, "actions=drop") {
		t.Fatalf("the bucket update did not install the drop action: %s", groups)
	}

	if after := reconciliationCounter(t, settings, flow.Cookie()); after != before {
		t.Errorf("flow packet counter changed from %d to %d on the group update", before, after)
	}

	runReconciliationOFCTL(t, settings, "packet-out", packet)
	if after := reconciliationCounter(t, settings, flow.Cookie()); after != before+1 {
		t.Errorf("flow packet counter = %d after another packet, want %d", after, before+1)
	}

	settings.OpenFlow.Groups = nil
	err := Setup(t.Context(), settings, nil)
	if !errors.Is(err, errReferencedGroup) ||
		!strings.Contains(err.Error(), `group 1, rule "forward"`) {
		t.Fatalf("expected the installer to reject deleting group 1, got %v", err)
	}

	if after := reconciliationCounter(t, settings, flow.Cookie()); after != before+1 {
		t.Errorf("flow packet counter = %d after the rejected delete, want %d", after, before+1)
	}

	if actual := runReconciliationOFCTL(t, settings, "dump-groups"); actual != groups {
		t.Errorf("the rejected delete changed the installed group: %s", actual)
	}
}

func TestInstallGroupDeletionProtectsForeignFlows(t *testing.T) {
	for _, update := range []struct {
		name       string
		changeFlow bool
	}{
		{name: "group only"},
		{name: "flow and group", changeFlow: true},
	} {
		t.Run(
			update.name,
			func(t *testing.T) {
				settings := reconciliationBridge(t, "br-group-delete")
				flow := ovsconfig.Flow{
					Name:     "forward",
					Priority: 100,
					Actions:  []ovsconfig.Action{{ID: 1, Name: "drop"}},
				}
				initial := flow
				foreignAction := "group:0x6d770001"
				if update.changeFlow {
					initial.Actions = []ovsconfig.Action{{ID: 1, Name: "group", Argument: "1"}}
					flow.Priority++
					foreignAction = "clone(group:0x6d770001,output:LOCAL)"
				}

				settings.OpenFlow.Flows = []ovsconfig.Flow{initial}
				settings.OpenFlow.Groups = []ovsconfig.Group{
					{
						ID:   1,
						Type: ovsconfig.GroupIndirect,
						Buckets: []ovsconfig.Bucket{
							{
								ID:      1,
								Actions: []ovsconfig.Action{{ID: 1, Name: "drop"}},
							},
						},
					},
				}
				if err := Setup(t.Context(), settings, nil); err != nil {
					t.Fatal(err)
				}

				const foreignSelector = "cookie=0x7b/-1,table=11"
				runReconciliationOFCTL(
					t,
					settings,
					"add-flow",
					"cookie=0x7b,table=11,priority=12,actions="+foreignAction,
				)
				frame := "02000000000202000000000188b5" + strings.Repeat("00", 46)
				runReconciliationOFCTL(
					t,
					settings,
					"packet-out",
					"in_port=LOCAL,packet="+frame+",actions=resubmit(,0)",
				)
				packets := reconciliationCounter(t, settings, flow.Cookie())
				if packets == 0 {
					t.Fatal("the packet did not increment the managed flow counter")
				}

				groups := runReconciliationOFCTL(t, settings, "dump-groups")
				foreign := runReconciliationOFCTL(t, settings, "dump-flows", foreignSelector)
				_, foreignActions, found := strings.Cut(foreign, "priority=12 actions=")
				if !found {
					t.Fatalf("OVS did not install the foreign flow: %s", foreign)
				}

				settings.OpenFlow.Groups = nil
				settings.OpenFlow.Flows = []ovsconfig.Flow{flow}
				const foreignLabel = "group 1, foreign flow in table 11 with priority 12 and cookie 0x7b"
				err := Setup(t.Context(), settings, nil)
				if !errors.Is(err, errReferencedGroup) ||
					!strings.Contains(err.Error(), foreignLabel) {
					t.Fatalf("expected the installer to reject deleting group 1, got %v", err)
				}

				foreign = runReconciliationOFCTL(t, settings, "dump-flows", foreignSelector)
				if !strings.HasSuffix(foreign, "priority=12 actions="+foreignActions) {
					t.Errorf("the rejected delete changed the foreign flow: %s", foreign)
				}
				if actual := runReconciliationOFCTL(t, settings, "dump-groups"); actual != groups {
					t.Errorf("the rejected delete changed the installed groups: %s", actual)
				}
				if after := reconciliationCounter(t, settings, flow.Cookie()); after != packets {
					t.Errorf(
						"managed flow packet counter = %d after rejection, want %d",
						after,
						packets,
					)
				}

				runReconciliationOFCTL(t, settings, "del-flows", foreignSelector)
				if err := Setup(t.Context(), settings, nil); err != nil {
					t.Fatalf("delete group after removing the foreign flow: %v", err)
				}
				remainingGroups := runReconciliationOFCTL(t, settings, "dump-groups")
				if strings.Contains(remainingGroups, "group_id=") {
					t.Errorf("the installer retained the unreferenced group: %s", remainingGroups)
				}
				managedSelector := fmt.Sprintf("cookie=%#x/-1", flow.Cookie())
				managed := runReconciliationOFCTL(t, settings, "dump-flows", managedSelector)
				wanted := fmt.Sprintf("priority=%d actions=drop", flow.Priority)
				if !strings.Contains(managed, wanted) {
					t.Errorf("the installer did not leave the desired managed flow: %s", managed)
				}
				wantedCounter := fmt.Sprintf("n_packets=%d,", packets)
				if !update.changeFlow && !strings.Contains(managed, wantedCounter) {
					t.Errorf(
						"the group deletion changed the managed flow counter from %d: %s",
						packets,
						managed,
					)
				}
			},
		)
	}
}

func TestInstallNPTReservesForeignTables(t *testing.T) {
	settings := reconciliationBridge(t, "br-npt-read")
	if err := Setup(t.Context(), settings, nil); err != nil {
		t.Fatal(err)
	}

	runReconciliationOFCTL(
		t,
		settings,
		"add-flow",
		"cookie=0x7b,table=253,priority=12,actions=resubmit(,252)",
	)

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
	if err := Setup(t.Context(), settings, nil); err != nil {
		t.Fatal(err)
	}

	helpers := runReconciliationOFCTL(
		t,
		settings,
		"dump-flows",
		fmt.Sprintf("cookie=%#x/-1", mwanFlowCookie),
	)
	if !strings.Contains(helpers, "table=251,") ||
		strings.Contains(helpers, "table=252,") || strings.Contains(helpers, "table=253,") {
		t.Fatalf("translation helpers must avoid the occupied and referenced tables: %s", helpers)
	}

	foreign := runReconciliationOFCTL(t, settings, "dump-flows", "cookie=0x7b/-1")
	if !strings.Contains(foreign, "table=253,") ||
		!strings.Contains(foreign, "actions=resubmit(,252)") {
		t.Fatalf("the installer changed the foreign flow: %s", foreign)
	}
}

func reconciliationBridge(t *testing.T, name string) ovsconfig.Config {
	t.Helper()

	socket := os.Getenv("MWAN_TEST_OVS_SOCKET")
	if socket == "" {
		t.Fatal("run make test-ovs to start a disposable OVS instance")
	}

	t.Cleanup(func() {
		output, err := exec.Command(
			"ovs-vsctl",
			"--timeout=5",
			"--db=unix:"+socket,
			"--if-exists",
			"del-br",
			name,
		).CombinedOutput()
		if err != nil {
			t.Errorf("remove the test bridge: %v: %s", err, output)
		}
	})

	return ovsconfig.Config{
		Socket:        socket,
		Bridge:        name,
		DatapathType:  "netdev",
		TimeoutMillis: 5000,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			Socket:              filepath.Join(filepath.Dir(socket), name+".mgmt"),
		},
	}
}

func runReconciliationOFCTL(
	t *testing.T,
	settings ovsconfig.Config,
	command string,
	args ...string,
) string {
	t.Helper()

	options := []string{"-O", "OpenFlow15", command, "unix:" + settings.OpenFlow.Socket}
	output, err := exec.CommandContext(
		t.Context(),
		"ovs-ofctl",
		append(options, args...)...,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("ovs-ofctl %s: %v: %s", command, err, output)
	}

	return string(output)
}

func reconciliationCounter(t *testing.T, settings ovsconfig.Config, cookie uint64) uint64 {
	t.Helper()

	flow := runReconciliationOFCTL(t, settings, "dump-flows", fmt.Sprintf("cookie=%#x/-1", cookie))
	_, fields, found := strings.Cut(flow, "n_packets=")
	if !found {
		t.Fatalf("OVS did not report the packet counter for cookie %#x: %s", cookie, flow)
	}

	count, _, _ := strings.Cut(fields, ",")
	value, err := strconv.ParseUint(count, 10, 64)
	if err != nil {
		t.Fatalf("invalid packet counter for cookie %#x: %v", cookie, err)
	}

	return value
}
