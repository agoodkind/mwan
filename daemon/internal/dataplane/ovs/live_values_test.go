package ovs

// Unit tests verify the three-state live-value model (known, pending,
// withdrawn), preservation of installed OpenFlow flows and buckets while
// values are pending or switch readback fails, startup timeout alerts without
// rule removal, bounded neighbor re-probes on NUD_FAILED, removal on lease
// expiry or NAK, and per-family omitted rule metadata on cold boot.
//
// Example:
//
//	next-hop neighbor transitions to NUD_FAILED -> installed rule stays in
//	diff while immediate bounded re-probe runs before ReconcileInterval

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
)

const (
	liveValTestProbePollMillis = 100
	liveValTestReconcileInt    = 30 * time.Second
	liveValTestPollWait        = 100 * time.Millisecond
	liveValTestSecondWait      = 200 * time.Millisecond
)

func TestStartupTimeoutKeepsRulesAndRaisesAlert(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), true)
			defer harness.close(t)

			recorder := new(ovsAlertRecorder)
			harness.mod.Env.Alerts = recorder

			harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)
			deadline := harness.triggerDeferral(t)

			time.Sleep(time.Until(deadline))
			synctest.Wait()
			waitForRequestReason(t, harness.requests, startupRebindExpiredReason, "deadline expiry")

			if err := harness.mod.Reconcile(t.Context(), harness.logger); !errors.Is(
				err,
				errApplyPending,
			) {
				t.Fatalf("post-deadline Reconcile error = %v, want errApplyPending", err)
			}

			receiveChannel(t, harness.preservedChecks, "post-deadline preservation check")
			synctest.Wait()

			if harness.setupCalls() != 0 {
				t.Fatalf("setup called %d times after timeout, want 0", harness.setupCalls())
			}

			if !recorder.Active(ovsStartupPendingAlertKind, startupTestBridge) {
				t.Fatalf(
					"alert %q:%q not active after startup timeout",
					ovsStartupPendingAlertKind,
					startupTestBridge,
				)
			}

			// DHCP answers after startup-timeout-millis -> full bundle installs and alert resolves.
			harness.bindStartupDHCPv4()
			harness.bindStartupDHCPv6PD()
			harness.recordObservedSnapshot(
				[]netstate.CurrentRoute{
					{
						Family: startupTestFamilyV6,
						Dest:   "default",
						Via:    startupTestIPv6GW,
						Metric: startupTestMetricV6,
					},
				},
				[]netstate.CurrentNeighbor{
					{
						Family:       startupTestFamilyV4,
						IP:           startupTestIPv4GW,
						HardwareAddr: startupTestV4MAC,
						State:        netlink.NUD_REACHABLE,
					},
					{
						Family:       startupTestFamilyV6,
						IP:           startupTestIPv6GW,
						HardwareAddr: startupTestV6MAC,
						State:        netlink.NUD_REACHABLE,
					},
				},
			)
			waitForRequestReason(t, harness.requests, "connection observation changed", "neighbors")

			applied := harness.convergeApply(t, "late DHCP recovery")
			assertBoundStartupBundle(t, applied)

			harness.mod.EvaluateAlerts(t.Context(), harness.logger, time.Now())
			if recorder.Active(ovsStartupPendingAlertKind, startupTestBridge) {
				t.Fatalf(
					"alert %q:%q remained active after late DHCP recovery",
					ovsStartupPendingAlertKind,
					startupTestBridge,
				)
			}
		},
	)
}

func TestStartupPreservationReadFailureKeepsRules(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), true)
			defer harness.close(t)

			var (
				mu         sync.Mutex
				readErr    = errors.New("switch readback socket error")
				readChecks = make(chan struct{}, startupTestReqBuf)
			)

			harness.mod.readPreservedSwitch = func(
				_ context.Context,
				_ ovsconfig.Config,
			) (bool, error) {
				mu.Lock()
				err := readErr
				mu.Unlock()

				select {
				case readChecks <- struct{}{}:
				default:
				}

				if err != nil {
					return false, err
				}

				return true, nil
			}

			harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)

			if err := harness.mod.Reconcile(t.Context(), harness.logger); !errors.Is(
				err,
				errApplyPending,
			) {
				t.Fatalf("first Reconcile error = %v, want errApplyPending", err)
			}

			waitForRequestReason(t, harness.requests, "OpenFlow monitor connected", "monitor")
			receiveChannel(t, readChecks, "failing preservation check")
			waitForRequestReason(t, harness.requests, "OVS configuration failed", "read failure")
			synctest.Wait()

			if harness.setupCalls() != 0 {
				t.Fatalf(
					"setup called %d times after preservation read failure, want 0",
					harness.setupCalls(),
				)
			}

			err := harness.mod.Reconcile(t.Context(), harness.logger)
			if !errors.Is(err, errStartupPreservationRead) {
				t.Fatalf("Reconcile error = %v, want errStartupPreservationRead", err)
			}

			// When readback recovers and reports preserved rules, startup deferral resumes.
			mu.Lock()
			readErr = nil
			mu.Unlock()

			time.Sleep(startupTestReconnect * time.Millisecond)
			synctest.Wait()
			receiveChannel(t, readChecks, "retried preservation check")
			synctest.Wait()

			if harness.setupCalls() != 0 {
				t.Fatalf(
					"setup called %d times after preserved readback recovered, want 0",
					harness.setupCalls(),
				)
			}
		},
	)
}

func TestNextHopNUDFailedPreservesRulesAndReprobesWithBackoff(t *testing.T) {
	t.Run(
		"compile preserves pending flow and bucket while updating unrelated flow",
		func(t *testing.T) {
			t.Parallel()

			now := time.Unix(testNextHopBaseEpoch, 0)
			ports := map[string]uint32{"wan0": 1, "wan1": 2}
			baseCfg := ovsconfig.OpenFlowConfig{
				Flows: []ovsconfig.Flow{
					{
						Name:     "v6-egress",
						Priority: 200,
						Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
						Actions: []ovsconfig.Action{
							{ID: 1, SetEthDst: "${ipv6-next-hop-mac:isp}"},
							{ID: 2, Output: "wan0"},
						},
					},
					{
						Name:     "unrelated",
						Priority: 100,
						Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
						Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
					},
				},
				Groups: []ovsconfig.Group{
					{
						ID:   1,
						Type: ovsconfig.GroupSelect,
						Buckets: []ovsconfig.Bucket{
							{
								ID: 1,
								Actions: []ovsconfig.Action{
									{ID: 1, SetEthDst: "${ipv6-next-hop-mac:isp}"},
									{ID: 2, Output: "wan0"},
								},
							},
							{
								ID:      2,
								Actions: []ovsconfig.Action{{ID: 1, Output: "wan1"}},
							},
						},
					},
				},
			}

			reachable := leaseValues{
				now: now,
				connections: map[string]wanstate.ConnectionState{
					"isp": {
						ID:          "isp",
						LinkState:   "up",
						Observation: "fresh",
						IPv6: wanstate.FamilyState{
							ConfiguredGateway: netip.MustParseAddr(testNextHopV6GW),
							Neighbors: []netstate.CurrentNeighbor{
								{
									Family:       testNextHopFamilyV6,
									IP:           testNextHopV6GW,
									HardwareAddr: testNextHopRouterMAC,
									State:        netlink.NUD_REACHABLE,
								},
							},
						},
					},
				},
			}

			boundInitial, omittedInitial, err := reachable.openFlow(t.Context(), baseCfg)
			if err != nil {
				t.Fatalf("initial openFlow: %v", err)
			}

			if len(omittedInitial) != 0 {
				t.Fatalf("initial omitted = %+v, want empty", omittedInitial)
			}

			initialFlows, initialGroups, _, err := compileOpenFlow(
				t.Context(),
				&boundInitial,
				ports,
				nil,
				&installedEntries{},
			)
			if err != nil {
				t.Fatalf("initial compileOpenFlow: %v", err)
			}

			installed := buildInstalledFromCompiled(t, initialFlows, initialGroups)

			// Transition neighbor to NUD_FAILED and change the unrelated flow output.
			failedCfg := *cloneOpenFlowConfig(&baseCfg)
			failedCfg.Flows[1].Actions[0].Output = "wan1"

			nudFailed := leaseValues{
				now: now.Add(time.Second),
				connections: map[string]wanstate.ConnectionState{
					"isp": {
						ID:          "isp",
						LinkState:   "up",
						Observation: "fresh",
						IPv6: wanstate.FamilyState{
							ConfiguredGateway: netip.MustParseAddr(testNextHopV6GW),
							Neighbors: []netstate.CurrentNeighbor{
								{
									Family:       testNextHopFamilyV6,
									IP:           testNextHopV6GW,
									HardwareAddr: "",
									State:        netlink.NUD_FAILED,
								},
							},
						},
					},
				},
			}

			boundFailed, omittedFailed, err := nudFailed.openFlow(t.Context(), failedCfg)
			if err != nil {
				t.Fatalf("nudFailed openFlow: %v", err)
			}

			if len(omittedFailed) != 2 {
				t.Fatalf("omittedFailed count = %d, want 2 (flow + bucket)", len(omittedFailed))
			}

			for _, entry := range omittedFailed {
				if entry.State != LiveValuePending {
					t.Fatalf(
						"omitted entry %+v state = %v, want LiveValuePending",
						entry,
						entry.State,
					)
				}
			}

			installed.SetOmitted(omittedFailed)
			installed.SetPreservedFlows(make(map[flowIdentity]bool))

			nextFlows, nextGroups, effectiveOmitted, err := compileOpenFlow(
				t.Context(),
				&boundFailed,
				ports,
				nil,
				&installed,
			)
			if err != nil {
				t.Fatalf("nudFailed compileOpenFlow: %v", err)
			}

			if len(effectiveOmitted) != 0 {
				t.Fatalf(
					"effectiveOmitted = %+v, want empty because installed rules are preserved",
					effectiveOmitted,
				)
			}

			diff, err := flowChangesWithPreserved(
				installed.Flows(),
				nextFlows,
				installed.PreservedFlows(),
			)
			if err != nil {
				t.Fatalf("flowChangesWithPreserved: %v", err)
			}

			if len(diff) != 1 || diff[0].Command != openflow15.FC_MODIFY_STRICT ||
				diff[0].Cookie != failedCfg.Flows[1].Cookie() {
				t.Fatalf("flow diff = %+v, want only modify of unrelated flow", diff)
			}

			groupDiff, err := groupChanges(installed.Groups(), nextGroups)
			if err != nil {
				t.Fatalf("groupChanges: %v", err)
			}

			if len(groupDiff) != 0 {
				t.Fatalf(
					"group diff = %+v, want empty because pending bucket is preserved",
					groupDiff,
				)
			}
		},
	)

	t.Run(
		"NUD_FAILED triggers immediate bounded re-probe before ReconcileInterval",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					var (
						mu     sync.Mutex
						probed []netip.Addr
					)

					requests := make(chan string, startupTestReqBuf)
					mod := &module{
						probeNeighbor: func(
							_ context.Context,
							_ string,
							_ int,
							target netip.Addr,
						) error {
							mu.Lock()
							probed = append(probed, target)
							mu.Unlock()

							return nil
						},
						neighborProbes: make(map[neighborProbeKey]*neighborProbeState),
					}
					mod.Env = testOVSEnv(nil, nil, liveValTestReconcileInt)
					mod.Env.RequestReconcile = func(reason string) {
						sendRequestReason(requests, reason)
					}
					defer func() {
						mod.Lock()
						mod.clearAllNeighborProbesLocked()
						mod.Unlock()
					}()

					settings := ovsconfig.Config{
						StatusPollMillis: liveValTestProbePollMillis,
						OpenFlow: &ovsconfig.OpenFlowConfig{
							Flows: []ovsconfig.Flow{
								{
									Name: "prefix-out",
									Actions: []ovsconfig.Action{
										{ID: 1, SetEthDst: "${ipv6-next-hop-mac:isp}"},
									},
								},
							},
						},
					}

					failedSnap := testNextHopProbeSnapshot([]netstate.CurrentNeighbor{
						{
							Family:       testNextHopFamilyV6,
							IP:           testNextHopV6GW,
							HardwareAddr: "",
							State:        netlink.NUD_FAILED,
						},
					})
					recoveredSnap := testNextHopProbeSnapshot([]netstate.CurrentNeighbor{
						{
							Family:       testNextHopFamilyV6,
							IP:           testNextHopV6GW,
							HardwareAddr: testNextHopRouterMAC,
							State:        netlink.NUD_REACHABLE,
						},
					})

					runPass := func(snap wanstate.Snapshot) {
						now := time.Now()
						leases := resolveLeaseSnapshot(snap.Connections, now)
						mod.triggerMissingNeighborProbes(t.Context(), settings, snap, leases, now)
					}

					// First NUD_FAILED pass probes immediately.
					runPass(failedSnap)
					mu.Lock()
					count := len(probed)
					mu.Unlock()
					if count != 1 {
						t.Fatalf("immediate probe count = %d, want 1", count)
					}

					// Backoff timer fires after 100ms (well before 30s ReconcileInterval).
					time.Sleep(liveValTestPollWait)
					synctest.Wait()
					waitForRequestReason(
						t,
						requests,
						"retry next-hop neighbor probe",
						"first retry",
					)

					runPass(failedSnap)
					mu.Lock()
					count = len(probed)
					mu.Unlock()
					if count != 2 {
						t.Fatalf("second probe count = %d, want 2", count)
					}

					// Second backoff doubles to 200ms.
					time.Sleep(liveValTestPollWait)
					synctest.Wait()
					if len(requests) != 0 {
						t.Fatalf("backoff timer fired early: %q", <-requests)
					}

					time.Sleep(liveValTestPollWait)
					synctest.Wait()
					waitForRequestReason(
						t,
						requests,
						"retry next-hop neighbor probe",
						"second retry",
					)

					// Neighbor returns -> probe timer stops.
					runPass(recoveredSnap)
					time.Sleep(liveValTestSecondWait)
					synctest.Wait()
					if len(requests) != 0 {
						t.Fatalf("unexpected retry after recovery: %q", <-requests)
					}
				},
			)
		},
	)
}

func TestLeaseExpiryAndNAKWithdrawRules(t *testing.T) {
	t.Parallel()

	now := time.Unix(testNextHopBaseEpoch, 0)
	expires := now.Add(time.Hour)
	ports := map[string]uint32{"wan0": 1}

	cfg := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:     "v4-nat",
				Priority: 200,
				Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
				Actions: []ovsconfig.Action{
					{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "${dhcpv4:isp}"}},
					{ID: 2, Output: "wan0"},
				},
			},
			{
				Name:     "permanent",
				Priority: 10,
				Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
			},
		},
	}

	boundValues := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			"isp": {
				ID:        "isp",
				LinkState: "up",
				IPv4: wanstate.FamilyState{
					Acquisition:     "bound",
					AssignmentValid: "valid",
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.10/24"),
							Valid:      true,
							ValidUntil: &expires,
						},
					},
				},
			},
		},
	}

	boundCfg, _, err := boundValues.openFlow(t.Context(), cfg)
	if err != nil {
		t.Fatalf("bound openFlow: %v", err)
	}

	initialFlows, initialGroups, _, err := compileOpenFlow(
		t.Context(),
		&boundCfg,
		ports,
		nil,
		&installedEntries{},
	)
	if err != nil {
		t.Fatalf("bound compileOpenFlow: %v", err)
	}

	for _, testCase := range []struct {
		name   string
		values leaseValues
	}{
		{
			name: "lease expired",
			values: leaseValues{
				now: expires,
				connections: map[string]wanstate.ConnectionState{
					"isp": {
						ID:        "isp",
						LinkState: "up",
						IPv4: wanstate.FamilyState{
							Acquisition:     "expired",
							AssignmentValid: "expired",
							Assignments: []interfaceintent.Assignment{
								{
									Kind:       interfaceintent.AssignmentDHCPv4,
									Value:      netip.MustParsePrefix("192.0.2.10/24"),
									Valid:      true,
									ValidUntil: &expires,
								},
							},
						},
					},
				},
			},
		},
		{
			name: "server sent NAK",
			values: leaseValues{
				now: now.Add(time.Minute),
				connections: map[string]wanstate.ConnectionState{
					"isp": {
						ID:        "isp",
						LinkState: "up",
						IPv4: wanstate.FamilyState{
							Acquisition:     "recovery-rejected",
							AssignmentValid: "pending",
						},
					},
				},
			},
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				installed := buildInstalledFromCompiled(t, initialFlows, initialGroups)

				nextCfg, omitted, err := testCase.values.openFlow(t.Context(), cfg)
				if err != nil {
					t.Fatalf("openFlow: %v", err)
				}

				if len(omitted) != 1 || omitted[0].State != LiveValueWithdrawn ||
					omitted[0].Connection != "isp" || omitted[0].Family != familyIPv4Name {
					t.Fatalf("omitted = %+v, want one withdrawn IPv4 rule for isp", omitted)
				}

				installed.SetOmitted(omitted)
				installed.SetPreservedFlows(make(map[flowIdentity]bool))

				nextFlows, _, effectiveOmitted, err := compileOpenFlow(
					t.Context(),
					&nextCfg,
					ports,
					nil,
					&installed,
				)
				if err != nil {
					t.Fatalf("compileOpenFlow: %v", err)
				}

				if len(effectiveOmitted) != 1 {
					t.Fatalf("effectiveOmitted = %+v, want 1", effectiveOmitted)
				}

				diff, err := flowChangesWithPreserved(
					installed.Flows(),
					nextFlows,
					installed.PreservedFlows(),
				)
				if err != nil {
					t.Fatalf("flowChangesWithPreserved: %v", err)
				}

				if len(diff) != 1 || diff[0].Command != openflow15.FC_DELETE_STRICT ||
					diff[0].Cookie != cfg.Flows[0].Cookie() {
					t.Fatalf("flow diff = %+v, want FC_DELETE_STRICT for v4-nat", diff)
				}
			},
		)
	}
}

func TestColdBootOmittedRulesReportPerFamilyMetadata(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), false)
			defer harness.close(t)

			recorder := new(ovsAlertRecorder)
			harness.mod.Env.Alerts = recorder

			// Cold boot: IPv4 lease and MAC are present, IPv6 delegated prefix is missing.
			harness.seedAcquiringState("bound", startupStateAcquiring)
			harness.bindStartupDHCPv4()
			harness.recordObservedSnapshot(
				nil,
				[]netstate.CurrentNeighbor{
					{
						Family:       startupTestFamilyV4,
						IP:           startupTestIPv4GW,
						HardwareAddr: startupTestV4MAC,
						State:        netlink.NUD_REACHABLE,
					},
				},
			)
			waitForRequestReason(t, harness.requests, "connection observation changed", "v4 ready")

			harness.convergeApply(t, "cold boot ipv4 ready ipv6 pending")

			omitted := harness.mod.OmittedRules()
			if len(omitted) == 0 {
				t.Fatal("OmittedRules() = empty, want omitted IPv6 rule on cold boot")
			}

			for _, entry := range omitted {
				if entry.Family == familyIPv4Name {
					t.Fatalf("unexpected IPv4 omission on cold boot: %+v", entry)
				}

				if entry.Connection != startupTestConnID || entry.Family != familyIPv6Name {
					t.Fatalf(
						"omitted entry = %+v, want connection=%q family=%q",
						entry,
						startupTestConnID,
						familyIPv6Name,
					)
				}
			}

			harness.mod.EvaluateAlerts(t.Context(), harness.logger, time.Now())
			if !recorder.Active(ovsOmittedRulesAlertKind, startupTestBridge) {
				t.Fatalf(
					"alert %q:%q not active when rules are omitted on cold boot",
					ovsOmittedRulesAlertKind,
					startupTestBridge,
				)
			}
		},
	)
}

func buildInstalledFromCompiled(
	t *testing.T,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
) installedEntries {
	t.Helper()

	installedFlows := make(map[flowIdentity]flowContents, len(flows))
	installedGroups := make(map[uint32]installedGroup, len(groups))

	for _, flow := range flows {
		key, err := ruleKey(flow.Cookie, flow.TableId, flow.Priority, flow.Match, flow.Instructions)
		if err != nil {
			t.Fatalf("ruleKey: %v", err)
		}

		var rawMatch []byte

		for _, field := range flow.Match.Fields {
			encoded, encErr := marshalComparison(&field)
			if encErr != nil {
				t.Fatalf("marshal match field: %v", encErr)
			}

			rawMatch = append(rawMatch, encoded...)
		}

		installedFlows[key.Identity()] = key.Contents().WithRawMatch(string(rawMatch))
	}

	for _, group := range groups {
		desc := openflow15.NewGroupDesc()
		desc.GroupId = group.GroupId
		desc.Type = group.Type

		desc.Properties = group.Properties
		for _, bucket := range group.Buckets {
			desc.AddBucket(bucket)
		}

		wire, err := marshalComparison(desc)
		if err != nil {
			t.Fatalf("marshal GroupDesc: %v", err)
		}

		buckets := make(map[uint32]bool)
		bucketWire := make(map[uint32][]byte)
		bucketPos := make(map[uint32]int)
		key, err := groupDescriptionKey(wire, buckets, bucketWire, bucketPos)
		if err != nil {
			t.Fatalf("groupDescriptionKey: %v", err)
		}

		installedGroups[group.GroupId] = openflow.NewInstalledGroup(
			key,
			buckets,
			bucketWire,
			bucketPos,
		)
	}

	return openflow.NewInstalledEntries(installedFlows, installedGroups)
}

func TestPreservePendingFlowDoesNotKeepDifferentTable(t *testing.T) {
	t.Parallel()

	now := time.Unix(testNextHopBaseEpoch, 0)
	ports := map[string]uint32{"wan0": 1, "lan0": 2}
	initialCfg := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:     "shared-new",
				Table:    20,
				Priority: 100,
				Match:    &ovsconfig.Match{InPort: "lan0", Protocol: ovsconfig.ProtocolIP},
				Actions: []ovsconfig.Action{
					{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "203.0.113.10"}},
					{ID: 2, Output: "wan0"},
				},
			},
		},
	}

	initialFlows, initialGroups, _, err := compileOpenFlow(
		t.Context(),
		&initialCfg,
		ports,
		nil,
		&installedEntries{},
	)
	if err != nil {
		t.Fatalf("initial compileOpenFlow: %v", err)
	}

	installed := buildInstalledFromCompiled(t, initialFlows, initialGroups)

	movedCfg := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:     "shared-new",
				Table:    21,
				Priority: 100,
				Match:    &ovsconfig.Match{InPort: "lan0", Protocol: ovsconfig.ProtocolIP},
				Actions: []ovsconfig.Action{
					{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "${dhcpv4:isp}"}},
					{ID: 2, Output: "wan0"},
				},
			},
		},
	}

	acquiring := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			"isp": {
				ID:        "isp",
				LinkState: "up",
				IPv4: wanstate.FamilyState{
					Acquisition:     "acquiring",
					AssignmentValid: "pending",
				},
			},
		},
	}

	bound, omitted, err := acquiring.openFlow(t.Context(), movedCfg)
	if err != nil {
		t.Fatalf("acquiring.openFlow: %v", err)
	}

	if len(omitted) != 1 || omitted[0].State != LiveValuePending {
		t.Fatalf("omitted = %+v, want one LiveValuePending rule", omitted)
	}

	installed.SetOmitted(omitted)
	installed.SetPreservedFlows(make(map[flowIdentity]bool))

	nextFlows, _, effectiveOmitted, err := compileOpenFlow(
		t.Context(),
		&bound,
		ports,
		nil,
		&installed,
	)
	if err != nil {
		t.Fatalf("compileOpenFlow: %v", err)
	}

	if len(installed.PreservedFlows()) != 0 {
		t.Fatalf(
			"preservedFlows = %+v, want empty when flow moved from table 20 to table 21",
			installed.PreservedFlows(),
		)
	}

	if len(effectiveOmitted) != 1 || effectiveOmitted[0].Rule != "shared-new" {
		t.Fatalf(
			"effectiveOmitted = %+v, want shared-new kept omitted across table move",
			effectiveOmitted,
		)
	}

	diff, err := flowChangesWithPreserved(installed.Flows(), nextFlows, installed.PreservedFlows())
	if err != nil {
		t.Fatalf("flowChangesWithPreserved: %v", err)
	}

	if len(diff) != 1 || diff[0].Command != openflow15.FC_DELETE_STRICT || diff[0].TableId != 20 {
		t.Fatalf("flow diff = %+v, want strict delete of stale table-20 flow", diff)
	}
}
