//go:build linux && netns

package firewall

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netns"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestReconcileRepairsDeletedRulesAndRestoresPolicyDestinations(t *testing.T) {
	enterFirewallTestNamespace(t)

	policy := firewall.Config{
		Enabled:              true,
		InternalInterfaces:   []string{"lan0"},
		InternalNetworksIPv4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		ManagementInterface:  "mgmt0",
		ManagementServices:   []firewall.Service{{Protocol: "tcp", Port: 22}},
		KnownInterfaces:      []string{"lan0", "mgmt0", "wan0"},
		Paths: []firewall.ForwardingPath{
			{InternalInterface: "lan0", ExternalInterface: "wan0", IPv4: true, IPv6: true},
		},
		Providers: []firewall.Provider{
			{Interface: "wan0", Mark: 100, MasqueradeIPv4: true},
		},
		Policies: []firewall.Policy{
			{
				Name:                "example",
				ConnectionID:        "example",
				ProviderInterface:   "wan0",
				Protocol:            "udp",
				DestinationPrefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			},
		},
	}
	selected, err := New(policy)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := selected.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}
	if err := selected.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	const set = "mwan_policy_example_v4"
	runNFTTest(t, "add", "element", "inet", "mangle", set, "{", "203.0.113.0/24", "}")
	if err := selected.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	setOutput := runNFTTest(t, "list", "set", "inet", "mangle", set)
	if !strings.Contains(setOutput, "198.51.100.0/24") ||
		strings.Contains(setOutput, "203.0.113.0/24") {
		t.Fatalf("reconcile did not restore the configured destination: %s", setOutput)
	}

	desired, err := firewall.Compile(policy)
	if err != nil {
		t.Fatal(err)
	}

	runNFTTest(t, "flush", "ruleset")
	if err := selected.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	if _, err := firewall.Inspect(ctx, desired); err != nil {
		t.Fatalf("inspect repaired firewall policy: %v", err)
	}
}

func TestReconcileRepairsExternallyDeletedChains(t *testing.T) {
	enterFirewallTestNamespace(t)

	policy := firewall.Config{
		Enabled:              true,
		InternalInterfaces:   []string{"lan0"},
		InternalNetworksIPv4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		ManagementInterface:  "mgmt0",
		ManagementServices:   []firewall.Service{{Protocol: "tcp", Port: 22}},
		KnownInterfaces:      []string{"lan0", "mgmt0", "wan0"},
		Paths: []firewall.ForwardingPath{
			{InternalInterface: "lan0", ExternalInterface: "wan0", IPv4: true, IPv6: true},
		},
		Providers: []firewall.Provider{
			{Interface: "wan0", Mark: 100, MasqueradeIPv4: true},
		},
	}
	selected, err := New(policy)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := selected.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}
	events, closeMonitor, err := subscribeNFTEvents(ctx, log)
	if err != nil {
		t.Fatal(err)
	}
	defer closeMonitor()
	if err := selected.Reconcile(ctx, log); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	state := store.Snapshot().IntendedByOwner["firewall"]
	if state.Rules == "" || state.Error != "" {
		t.Fatalf("firewall state after reconcile: %+v", state)
	}
	runNFTTest(t, "list", "chain", "inet", "filter", "forward")
	runNFTTest(t, "add", "chain", "inet", "filter", "external")
	runNFTTest(t, "delete", "chain", "inet", "filter", "external")
	assertFirewallRepairAfterExternalDeletion(t, log, events)
}

func assertFirewallRepairAfterExternalDeletion(
	t *testing.T,
	log *slog.Logger,
	events <-chan *nftables.MonitorEvent,
) {
	t.Helper()
	module := &Module{}
	requests := 0
	module.InitBase(&controller.Env{
		Log:              log,
		RequestReconcile: func(string) { requests++ },
	})
	deadline := time.After(5 * time.Second)
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("nftables monitor closed before it reported the external deletion")
			}
			if event.Error != nil {
				t.Fatal(event.Error)
			}
			module.handleNFTEvent(t.Context(), log, event)
			chain, isChain := event.Data.(*nftables.Chain)
			if isChain && chain.Name == "external" &&
				event.Type == nftables.MonitorEventTypeDelChain {
				if requests != 1 {
					t.Fatalf("deleting the external chain requested %d repairs, want 1", requests)
				}
				return
			}
			if requests != 0 {
				t.Fatalf("installing firewall policy requested repair for %+v", event)
			}
		case <-deadline:
			t.Fatal("nftables monitor did not report the external deletion")
		}
	}
}

func enterFirewallTestNamespace(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	previous, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	current, err := netns.New()
	if err != nil {
		previous.Close()
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := netns.Set(previous); err != nil {
			t.Error(err)
		}
		current.Close()
		previous.Close()
		runtime.UnlockOSThread()
	})
}

func runNFTTest(t *testing.T, args ...string) string {
	t.Helper()
	output, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %v: %s", args, err, output)
	}
	return string(output)
}
