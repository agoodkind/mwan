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
	"goodkind.io/mwan/gateway/firewall"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestReconcileRepairsDeletedRulesAndRetriesFailedRefresh(t *testing.T) {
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
		PinnedProvider:        "wan0",
		PinnedSourceIPv4:      netip.MustParseAddr("192.0.2.10"),
		PinnedSourceIPv6:      netip.MustParseAddr("2001:db8::10"),
		PinnedSourcePort:      51820,
		PinnedDestinationPort: 51821,
		PinnedSetV4Name:       "pinned_v4",
		PinnedSetV6Name:       "pinned_v6",
	}
	selected, err := New(policy)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := selected.Init(ctx, &ifmgr.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}
	assertRefreshFailure := func() {
		t.Helper()
		err := selected.Reconcile(ctx, log)
		if err == nil || !strings.Contains(err.Error(), "request destination refresh") {
			t.Fatalf("reconcile error = %v, want destination refresh failure", err)
		}
		state := store.Snapshot().IntendedByOwner["firewall"]
		if state.Rules == "" || !strings.Contains(state.Error, destinationRefreshService) {
			t.Fatalf("firewall state after refresh failure: %+v", state)
		}
	}
	assertRefreshFailure()
	runNFTTest(t, "list", "table", "inet", "filter")
	runNFTTest(t, "add", "element", "inet", "mangle", "pinned_v4", "{", "203.0.113.0/24", "}")
	assertRefreshFailure()
	setOutput := runNFTTest(t, "list", "set", "inet", "mangle", "pinned_v4")
	if !strings.Contains(setOutput, "203.0.113.0/24") {
		t.Fatalf("destination refresh was lost: %s", setOutput)
	}
	desired, err := firewall.Compile(policy)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := firewall.ApplyWithReport(ctx, desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(unchanged.CreatedSets) != 0 {
		t.Fatalf("existing sets reported as new: %+v", unchanged.CreatedSets)
	}
	selected, err = New(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := selected.Init(ctx, &ifmgr.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}
	assertRefreshFailure()
	runNFTTest(t, "flush", "ruleset")
	recreated, err := firewall.ApplyWithReport(ctx, desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(recreated.CreatedSets) != 2 {
		t.Fatalf("recreated sets = %+v, want both destination sets", recreated.CreatedSets)
	}
	runNFTTest(t, "flush", "ruleset")
	assertRefreshFailure()
	if _, err := firewall.Inspect(ctx, desired); err != nil {
		t.Fatalf("inspect repaired firewall policy: %v", err)
	}
}

func TestReconcileRequestsNoRefreshWithoutPinnedProvider(t *testing.T) {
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
	if err := selected.Init(ctx, &ifmgr.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}
	events, closeMonitor, err := subscribeNFTEvents(ctx, log)
	if err != nil {
		t.Fatal(err)
	}
	defer closeMonitor()
	if err := selected.Reconcile(ctx, log); err != nil {
		t.Fatalf("reconcile without a pinned provider failed: %v", err)
	}
	state := store.Snapshot().IntendedByOwner["firewall"]
	if state.Rules == "" || state.Error != "" {
		t.Fatalf("firewall state without a pinned provider: %+v", state)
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
	module.InitBase(&ifmgr.Env{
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
