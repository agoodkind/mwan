package ovs

// Unit tests verify ${local-mac:<connection-id>} resolution from live Linux
// interface hardware addresses, pending omission and rule preservation when an
// interface is absent or has an empty/all-zero MAC, and link-change netlink
// triggers that re-apply OpenFlow rules when the interface MAC appears or
// changes.
//
// Example:
//
//	wan0 absent -> flow omitted as LiveValuePending (installed flow preserved)
//	RTM_NEWLINK wan0 02:00:00:00:00:11 -> Reconcile binds set-eth-src to 02:00:00:00:00:11

import (
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	localMACTestConnID      = "isp"
	localMACTestIface       = "enp3s0f0s12"
	localMACTestInitialMAC  = "02:00:00:00:00:11"
	localMACTestUpdatedMAC  = "02:00:00:00:00:22"
	localMACTestZeroMAC     = "00:00:00:00:00:00"
	localMACTestFlowName    = "egress-src-mac"
	localMACTestDBSocket    = "unix:/run/openvswitch/db.sock"
	localMACTestOFSocket    = "unix:/run/openvswitch/br-startup.mgmt"
	localMACTestTimeout     = 1000
	localMACTestPoll        = 50
	localMACTestPortRetry   = 5000
	localMACTestReconnect   = 200
	localMACTestBaseEpoch   = 4000
	localMACTestPriority    = 200
	localMACTestOtherPrio   = 100
	localMACTestGroupID     = 1
	localMACTestBucketID    = 1
	localMACTestAltBucketID = 2
)

var errTestLinkAbsent = errors.New("link not found")

func parseLocalTestMAC(t *testing.T, text string) net.HardwareAddr {
	t.Helper()

	mac, err := net.ParseMAC(text)
	if err != nil {
		t.Fatalf("net.ParseMAC(%q): %v", text, err)
	}

	return mac
}

func localMACTestOpenFlowConfig() ovsconfig.OpenFlowConfig {
	return ovsconfig.OpenFlowConfig{
		Socket:              localMACTestOFSocket,
		UpdateTimeoutMillis: localMACTestTimeout,
		ReconnectMaxMillis:  localMACTestReconnect,
		Flows: []ovsconfig.Flow{
			{
				Name:     localMACTestFlowName,
				Priority: localMACTestPriority,
				Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
				Actions: []ovsconfig.Action{
					{ID: 1, SetEthSrc: "${local-mac:" + localMACTestConnID + "}"},
					{ID: 2, Output: "wan0"},
				},
			},
			{
				Name:     "unrelated",
				Priority: localMACTestOtherPrio,
				Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
				Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   localMACTestGroupID,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: localMACTestBucketID,
						Actions: []ovsconfig.Action{
							{ID: 1, SetEthSrc: "${local-mac:" + localMACTestConnID + "}"},
							{ID: 2, Output: "wan0"},
						},
					},
					{
						ID:      localMACTestAltBucketID,
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan1"}},
					},
				},
			},
		},
	}
}

func TestLocalMACResolutionAndPendingPreservation(t *testing.T) {
	t.Parallel()

	now := time.Unix(localMACTestBaseEpoch, 0)
	ports := map[string]uint32{"wan0": 1, "wan1": 2}
	baseCfg := localMACTestOpenFlowConfig()
	connections := map[string]wanstate.ConnectionState{
		localMACTestConnID: {
			ID:             localMACTestConnID,
			ConfiguredName: localMACTestIface,
		},
	}

	resolvedValues := leaseValues{
		connections: connections,
		now:         now,
		lookupLocalMAC: func(ifaceName string) (net.HardwareAddr, error) {
			if ifaceName != localMACTestIface {
				t.Errorf("lookupLocalMAC iface = %q, want %q", ifaceName, localMACTestIface)
			}

			return parseLocalTestMAC(t, localMACTestInitialMAC), nil
		},
	}

	boundCfg, omitted, err := resolvedValues.openFlow(t.Context(), baseCfg)
	if err != nil {
		t.Fatalf("openFlow resolved error = %v", err)
	}

	if len(omitted) != 0 {
		t.Fatalf("openFlow resolved omitted = %+v, want empty", omitted)
	}

	if got := boundCfg.Flows[0].Actions[0].SetEthSrc; got != localMACTestInitialMAC {
		t.Fatalf("bound flow set-eth-src = %q, want %q", got, localMACTestInitialMAC)
	}

	if got := boundCfg.Groups[0].Buckets[0].Actions[0].SetEthSrc; got != localMACTestInitialMAC {
		t.Fatalf("bound bucket set-eth-src = %q, want %q", got, localMACTestInitialMAC)
	}

	initialFlows, initialGroups, _, err := compileOpenFlow(
		t.Context(),
		&boundCfg,
		ports,
		nil,
		&installedEntries{},
	)
	if err != nil {
		t.Fatalf("initial compileOpenFlow error = %v", err)
	}

	for _, unavailableCase := range []struct {
		name   string
		lookup lookupLocalMACFunc
	}{
		{
			name: "missing interface",
			lookup: func(string) (net.HardwareAddr, error) {
				return nil, errTestLinkAbsent
			},
		},
		{
			name: "empty hardware address",
			lookup: func(string) (net.HardwareAddr, error) {
				return net.HardwareAddr{}, nil
			},
		},
		{
			name: "all-zero hardware address",
			lookup: func(string) (net.HardwareAddr, error) {
				return parseLocalTestMAC(t, localMACTestZeroMAC), nil
			},
		},
	} {
		t.Run(
			unavailableCase.name,
			func(t *testing.T) {
				t.Parallel()

				pendingValues := leaseValues{
					connections:    connections,
					now:            now,
					lookupLocalMAC: unavailableCase.lookup,
				}

				pendingCfg, pendingOmitted, bindErr := pendingValues.openFlow(t.Context(), baseCfg)
				if bindErr != nil {
					t.Fatalf("openFlow pending error = %v", bindErr)
				}

				if len(pendingOmitted) != 2 {
					t.Fatalf(
						"pending omitted count = %d, want 2 (%+v)",
						len(pendingOmitted),
						pendingOmitted,
					)
				}

				for _, entry := range pendingOmitted {
					if entry.State != LiveValuePending {
						t.Errorf("omitted %q state = %v, want pending", entry.Rule, entry.State)
					}

					if entry.Reason != OmitReasonNoLocalMAC {
						t.Errorf(
							"omitted %q reason = %q, want %q",
							entry.Rule,
							entry.Reason,
							OmitReasonNoLocalMAC,
						)
					}
				}

				installed := buildInstalledFromCompiled(t, initialFlows, initialGroups)
				installed.omitted = pendingOmitted
				installed.preservedFlows = make(map[flowIdentity]bool)

				preservedFlows, preservedGroups, effectiveOmitted, compileErr := compileOpenFlow(
					t.Context(),
					&pendingCfg,
					ports,
					nil,
					&installed,
				)
				if compileErr != nil {
					t.Fatalf("compileOpenFlow pending error = %v", compileErr)
				}

				if len(effectiveOmitted) != 0 {
					t.Fatalf("effectiveOmitted = %+v, want empty when preserved", effectiveOmitted)
				}

				// The unrelated flow is compiled in pendingCfg, while the pending flow
				// stays in installed.preservedFlows so the switch diff keeps it active.
				if len(preservedFlows) != 1 || len(installed.preservedFlows) != 1 {
					t.Fatalf(
						"compiled flows = %d, preservedFlows = %d; want 1 and 1",
						len(preservedFlows),
						len(installed.preservedFlows),
					)
				}

				if len(preservedGroups) != 1 || len(preservedGroups[0].Buckets) != 2 {
					t.Fatalf(
						"preserved group buckets = %d, want 2",
						len(preservedGroups[0].Buckets),
					)
				}
			},
		)
	}
}

func makeTestLinkUpdate(msgType uint16, ifaceName string, mac net.HardwareAddr) netlink.LinkUpdate {
	return netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: msgType},
		Link: &netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{
				Name:         ifaceName,
				HardwareAddr: mac,
			},
		},
	}
}

func reconcileAndAwaitApply(
	t *testing.T,
	harness *startupRebindHarness,
	label string,
) ovsconfig.Config {
	t.Helper()

	var (
		applied    ovsconfig.Config
		hasApplied bool
	)

	drainApplied := func() {
		for len(harness.appliedConfigs) > 0 {
			applied = <-harness.appliedConfigs
			hasApplied = true
		}
	}

	for range startupTestMaxConverge {
		err := harness.mod.Reconcile(t.Context(), harness.logger)
		if err != nil && !errors.Is(err, errApplyPending) {
			t.Fatalf("%s reconcile error: %v", label, err)
		}

		synctest.Wait()
		drainApplied()

		for len(harness.requests) > 0 {
			<-harness.requests
		}

		if err == nil && hasApplied && harness.mod.workerIdle() {
			return applied
		}
	}

	t.Fatalf("%s did not converge to applied state", label)

	return applied
}

func TestLocalMACLinkChangeTriggersReconcileAndReapply(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			cfg := ovsconfig.Config{
				Bridge:             startupTestBridge,
				Socket:             localMACTestDBSocket,
				TimeoutMillis:      localMACTestTimeout,
				StatusPollMillis:   localMACTestPoll,
				PortRetryMaxMillis: localMACTestPortRetry,
				Ports: []ovsconfig.Port{
					{Name: "wan0", Type: "system", MTU: new(startupTestMTU)},
				},
				OpenFlow: &ovsconfig.OpenFlowConfig{
					Socket:              localMACTestOFSocket,
					UpdateTimeoutMillis: localMACTestTimeout,
					ReconnectMaxMillis:  localMACTestReconnect,
					Flows: []ovsconfig.Flow{
						{
							Name:     localMACTestFlowName,
							Priority: localMACTestPriority,
							Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
							Actions: []ovsconfig.Action{
								{ID: 1, SetEthSrc: "${local-mac:" + startupTestConnID + "}"},
								{ID: 2, Output: "wan0"},
							},
						},
					},
				},
			}

			harness := newStartupRebindHarness(t, cfg, false)
			defer harness.close(t)

			var (
				macMu       sync.Mutex
				currentMAC  net.HardwareAddr
				currentErr  = errTestLinkAbsent
				linkUpdates chan<- netlink.LinkUpdate
				subReady    = make(chan struct{}, 1)
			)

			harness.mod.lookupLocalMAC = func(ifaceName string) (net.HardwareAddr, error) {
				if ifaceName != startupTestIface {
					return nil, errTestLinkAbsent
				}

				macMu.Lock()
				defer macMu.Unlock()

				return currentMAC, currentErr
			}
			harness.mod.subscribeLink = func(
				ch chan<- netlink.LinkUpdate,
				done <-chan struct{},
				_ netlink.LinkSubscribeOptions,
			) error {
				macMu.Lock()
				linkUpdates = ch
				macMu.Unlock()

				select {
				case subReady <- struct{}{}:
				default:
				}

				go func() {
					<-done
					close(ch)
				}()

				return nil
			}

			// Initial cold-boot apply while the interface is absent omits the flow.
			applied := reconcileAndAwaitApply(t, harness, "cold boot without local MAC")
			if len(applied.OpenFlow.Flows) != 0 {
				t.Fatalf(
					"cold boot flows = %d, want 0 while MAC absent",
					len(applied.OpenFlow.Flows),
				)
			}

			receiveChannel(t, subReady, "link subscription ready")

			// Interface appears with initial MAC -> link event triggers reconcile and installs flow.
			initialMAC := parseLocalTestMAC(t, localMACTestInitialMAC)
			macMu.Lock()
			currentMAC = initialMAC
			currentErr = nil
			ch := linkUpdates
			macMu.Unlock()

			ch <- makeTestLinkUpdate(unix.RTM_NEWLINK, startupTestIface, initialMAC)
			synctest.Wait()
			waitForRequestReason(t, harness.requests, localMACChangedReason, "MAC appeared")

			applied = reconcileAndAwaitApply(t, harness, "apply initial local MAC")
			if len(applied.OpenFlow.Flows) != 1 ||
				applied.OpenFlow.Flows[0].Actions[0].SetEthSrc != localMACTestInitialMAC {
				t.Fatalf(
					"applied flow after appear = %+v, want %q",
					applied.OpenFlow.Flows,
					localMACTestInitialMAC,
				)
			}

			// Duplicate RTM_NEWLINK with unchanged MAC does not trigger another reconcile.
			ch <- makeTestLinkUpdate(unix.RTM_NEWLINK, startupTestIface, initialMAC)
			synctest.Wait()
			select {
			case reason := <-harness.requests:
				t.Fatalf("unexpected reconcile request %q on unchanged MAC", reason)
			default:
			}

			// Interface MAC changes -> link event triggers reconcile and updates flow.
			updatedMAC := parseLocalTestMAC(t, localMACTestUpdatedMAC)
			macMu.Lock()
			currentMAC = updatedMAC
			macMu.Unlock()

			ch <- makeTestLinkUpdate(unix.RTM_NEWLINK, startupTestIface, updatedMAC)
			synctest.Wait()
			waitForRequestReason(t, harness.requests, localMACChangedReason, "MAC changed")

			applied = reconcileAndAwaitApply(t, harness, "apply updated local MAC")
			if len(applied.OpenFlow.Flows) != 1 ||
				applied.OpenFlow.Flows[0].Actions[0].SetEthSrc != localMACTestUpdatedMAC {
				t.Fatalf(
					"applied flow after change = %+v, want %q",
					applied.OpenFlow.Flows,
					localMACTestUpdatedMAC,
				)
			}
		},
	)
}
