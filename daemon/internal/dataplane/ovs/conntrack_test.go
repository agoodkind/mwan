package ovs

// Unit tests verify NAT binding extraction from OpenFlow 1.5 rules and group
// buckets, stale (zone, NAT address/range) diffing including Part 5 preserved
// pending rules, NXT_CT_FLUSH encoding, and worker retry + alert behavior when
// post-commit conntrack flush fails.

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
)

func TestStaleCTNATBindingsDiff(t *testing.T) {
	ip := netip.MustParseAddr

	t.Run(
		"SNAT single address change",
		func(t *testing.T) {
			installed := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.1")},
			}
			desired := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.2"), AddrMax: ip("198.51.100.2")},
			}

			got := openflow.StaleCTNATBindings(installed, desired)
			want := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.1")},
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		},
	)

	t.Run(
		"DNAT address change",
		func(t *testing.T) {
			installed := []ctNATBinding{
				{Zone: 10, IsSNAT: false, AddrMin: ip("10.0.0.5"), AddrMax: ip("10.0.0.5")},
			}
			desired := []ctNATBinding{
				{Zone: 10, IsSNAT: false, AddrMin: ip("10.0.0.6"), AddrMax: ip("10.0.0.6")},
			}

			got := openflow.StaleCTNATBindings(installed, desired)
			want := []ctNATBinding{
				{Zone: 10, IsSNAT: false, AddrMin: ip("10.0.0.5"), AddrMax: ip("10.0.0.5")},
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		},
	)

	t.Run(
		"address range shrink and split",
		func(t *testing.T) {
			installed := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.5")},
			}
			desired := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.3"), AddrMax: ip("198.51.100.3")},
			}

			got := openflow.StaleCTNATBindings(installed, desired)
			want := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.2")},
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.4"), AddrMax: ip("198.51.100.5")},
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		},
	)

	t.Run(
		"two ISPs only one changes",
		func(t *testing.T) {
			installed := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.1")},
				{Zone: 20, IsSNAT: true, AddrMin: ip("203.0.113.1"), AddrMax: ip("203.0.113.1")},
			}
			desired := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.2"), AddrMax: ip("198.51.100.2")},
				{Zone: 20, IsSNAT: true, AddrMin: ip("203.0.113.1"), AddrMax: ip("203.0.113.1")},
			}

			got := openflow.StaleCTNATBindings(installed, desired)
			want := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.1")},
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		},
	)

	t.Run(
		"unchanged renewal flushes nothing",
		func(t *testing.T) {
			installed := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.4")},
			}
			desired := []ctNATBinding{
				{Zone: 10, IsSNAT: true, AddrMin: ip("198.51.100.1"), AddrMax: ip("198.51.100.4")},
			}

			if got := openflow.StaleCTNATBindings(installed, desired); len(got) != 0 {
				t.Fatalf("got %+v, want empty", got)
			}
		},
	)
}

func TestExtractAndCollectCTNATWithPreservedPendingFlow(t *testing.T) {
	numbers := map[string]uint32{"wan-a": 1, "wan-b": 2}
	zone10 := uint16(10)
	zone20 := uint16(20)

	snatFlow := ovsconfig.Flow{
		Name:     "snat-a",
		Table:    0,
		Priority: 100,
		Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
		Actions: []ovsconfig.Action{
			{
				ID: 1,
				CT: &ovsconfig.CTAction{
					Commit: true,
					Zone:   &zone10,
					NAT: &ovsconfig.CTNAT{
						Direction:  natDirectionSrc,
						Address:    "198.51.100.1",
						AddressEnd: "198.51.100.2",
					},
				},
			},
			{ID: 2, Output: "wan-a"},
		},
	}

	bareNATFlow := ovsconfig.Flow{
		Name:     "unnat-a",
		Table:    0,
		Priority: 90,
		Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
		Actions: []ovsconfig.Action{
			{
				ID: 1,
				CT: &ovsconfig.CTAction{
					Zone: &zone10,
					NAT:  &ovsconfig.CTNAT{},
				},
			},
		},
	}

	table1 := uint8(1)
	groupCfg := ovsconfig.Group{
		ID:   1,
		Type: ovsconfig.GroupIndirect,
		Buckets: []ovsconfig.Bucket{
			{
				ID: 1,
				Actions: []ovsconfig.Action{
					{
						ID: 1,
						CT: &ovsconfig.CTAction{
							Commit: true,
							Table:  &table1,
							Zone:   &zone20,
							NAT: &ovsconfig.CTNAT{
								Direction: natDirectionDst,
								Address:   "10.0.0.5",
							},
						},
					},
				},
			},
		},
	}

	compiledSNAT, err := marshalFlow(t.Context(), snatFlow, numbers)
	if err != nil {
		t.Fatalf("marshalFlow snat: %v", err)
	}

	compiledBare, err := marshalFlow(t.Context(), bareNATFlow, numbers)
	if err != nil {
		t.Fatalf("marshalFlow bare: %v", err)
	}

	compiledGroup, err := compileGroup(t.Context(), groupCfg, numbers)
	if err != nil {
		t.Fatalf("compileGroup: %v", err)
	}

	snatKey, err := ruleKey(
		compiledSNAT.Cookie,
		compiledSNAT.TableId,
		compiledSNAT.Priority,
		compiledSNAT.Match,
		compiledSNAT.Instructions,
	)
	if err != nil {
		t.Fatalf("ruleKey: %v", err)
	}

	// Simulate snat-a installed on switch and preserved because its live value
	// is pending (Part 5), plus a foreign flow whose NAT must never be touched.
	foreignID := openflow.NewFlowIdentity(0, 50, "foreign")
	installed := openflow.NewInstalledEntries(
		map[flowIdentity]flowContents{
			snatKey.Identity(): snatKey.Contents(),
			foreignID: openflow.NewFlowContents(
				0x1234, // non-mwan cookie
				snatKey.Contents().Instructions(),
			),
		},
		nil,
	)
	installed.SetPreservedFlows(map[flowIdentity]bool{
		snatKey.Identity(): true,
	})

	installedBindings, err := collectInstalledCTNAT(installed)
	if err != nil {
		t.Fatalf("collectInstalledCTNAT: %v", err)
	}

	if len(installedBindings) != 1 {
		t.Fatalf(
			"got %d installed bindings (want 1, ignoring foreign): %+v",
			len(installedBindings),
			installedBindings,
		)
	}

	// Desired omits snat-a (because it is pending) and includes bareNAT + group.
	desiredBindings, err := collectDesiredCTNAT(
		[]*openflow15.FlowMod{compiledBare},
		[]*openflow15.GroupMod{compiledGroup},
		installed,
	)
	if err != nil {
		t.Fatalf("collectDesiredCTNAT: %v", err)
	}

	// Preserved snat-a must remain in desiredBindings so nothing is marked stale.
	if stale := openflow.StaleCTNATBindings(installedBindings, desiredBindings); len(stale) != 0 {
		t.Fatalf("pending preserved flow marked NAT address stale: %+v", stale)
	}

	// Confirm the group bucket DNAT binding was extracted.
	wantGroupNAT := ctNATBinding{
		Zone:    20,
		IsSNAT:  false,
		AddrMin: netip.MustParseAddr("10.0.0.5"),
		AddrMax: netip.MustParseAddr("10.0.0.5"),
	}
	if !slices.Contains(desiredBindings, wantGroupNAT) {
		t.Fatalf("group bucket DNAT binding missing from %+v", desiredBindings)
	}
}

func TestHealthFlapPreservesNATBindingsWithoutCTFlush(t *testing.T) {
	t.Parallel()

	numbers := map[string]uint32{"p0": 1}
	zone4 := uint16(4)
	zone5 := uint16(5)
	table1 := uint8(1)

	makeConfig := func(snatAddr string) *ovsconfig.OpenFlowConfig {
		return &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{
				{
					Name:     "isp-a-v4-commit",
					Table:    31,
					Priority: 100,
					Condition: &ovsconfig.Condition{
						Family:            ovsconfig.ConditionFamilyIPv4,
						HealthyConnection: "isp-a",
					},
					Match: &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
					Actions: []ovsconfig.Action{
						{
							ID: 1,
							CT: &ovsconfig.CTAction{
								Commit: true,
								Zone:   &zone4,
								NAT: &ovsconfig.CTNAT{
									Direction: natDirectionSrc,
									Address:   snatAddr,
								},
							},
						},
						{ID: 2, Output: "p0"},
					},
				},
			},
			Groups: []ovsconfig.Group{
				{
					ID:   1,
					Type: ovsconfig.GroupSelect,
					Buckets: []ovsconfig.Bucket{
						{
							ID: 1,
							Condition: &ovsconfig.Condition{
								Family:            ovsconfig.ConditionFamilyIPv4,
								HealthyConnection: "isp-a",
							},
							Actions: []ovsconfig.Action{
								{
									ID: 1,
									CT: &ovsconfig.CTAction{
										Commit: true,
										Table:  &table1,
										Zone:   &zone5,
										NAT: &ovsconfig.CTNAT{
											Direction: natDirectionDst,
											Address:   "10.0.0.5",
										},
									},
								},
							},
						},
					},
				},
			},
		}
	}

	healthy := map[string]wanstate.MemberHealth{
		"isp-a": {V4Verdict: wanstate.HealthHealthy, Verdict: wanstate.HealthHealthy},
	}
	unhealthy := map[string]wanstate.MemberHealth{
		"isp-a": {V4Verdict: wanstate.HealthUnhealthy, Verdict: wanstate.HealthUnhealthy},
	}

	cfgInitial := makeConfig("203.0.113.10")
	compiledHealthy, err := compileOpenFlowForSwitch(
		t.Context(),
		cfgInitial,
		numbers,
		healthy,
		&installedEntries{},
		nil,
	)
	if err != nil {
		t.Fatalf("compileOpenFlowForSwitch healthy: %v", err)
	}

	if len(compiledHealthy.Flows()) != 1 || len(compiledHealthy.Groups()[0].Buckets) != 1 {
		t.Fatalf(
			"healthy compiled flows=%d buckets=%d, want 1/1",
			len(compiledHealthy.Flows()),
			len(compiledHealthy.Groups()[0].Buckets),
		)
	}

	installedFlow := compiledHealthy.Flows()[0]
	flowKey, err := ruleKey(
		installedFlow.Cookie,
		installedFlow.TableId,
		installedFlow.Priority,
		installedFlow.Match,
		installedFlow.Instructions,
	)
	if err != nil {
		t.Fatalf("ruleKey: %v", err)
	}

	installed := openflow.NewInstalledEntries(
		map[flowIdentity]flowContents{
			flowKey.Identity(): flowKey.Contents(),
		},
		nil,
	)

	// 1. WAN health flap to unhealthy with unchanged NAT address must not flush.
	compiledUnhealthy, err := compileOpenFlowForSwitch(
		t.Context(),
		cfgInitial,
		numbers,
		unhealthy,
		&installed,
		nil,
	)
	if err != nil {
		t.Fatalf("compileOpenFlowForSwitch unhealthy: %v", err)
	}

	if len(compiledUnhealthy.Flows()) != 0 || len(compiledUnhealthy.Groups()[0].Buckets) != 0 {
		t.Fatalf(
			"unhealthy active flows=%d buckets=%d, want 0/0",
			len(compiledUnhealthy.Flows()),
			len(compiledUnhealthy.Groups()[0].Buckets),
		)
	}

	staleOnFlap, desiredUnhealthy, err := computeStaleCTNAT(
		t.Context(),
		installed,
		compiledUnhealthy,
	)
	if err != nil {
		t.Fatalf("computeStaleCTNAT on health flap: %v", err)
	}

	if len(staleOnFlap) != 0 {
		t.Fatalf("health flap marked unchanged NAT addresses stale: %+v", staleOnFlap)
	}

	// 2. Lease change while still unhealthy (rule absent from switch) must still flush old IP.
	cfgRotated := makeConfig("203.0.113.20")
	compiledRotated, err := compileOpenFlowForSwitch(
		t.Context(),
		cfgRotated,
		numbers,
		unhealthy,
		&installedEntries{},
		nil,
	)
	if err != nil {
		t.Fatalf("compileOpenFlowForSwitch rotated while unhealthy: %v", err)
	}

	rotatedCtx := withSetupState(
		t.Context(),
		&setupContextState{previousDesiredNAT: desiredUnhealthy},
	)
	staleOnRotate, _, err := computeStaleCTNAT(
		rotatedCtx,
		installedEntries{},
		compiledRotated,
	)
	if err != nil {
		t.Fatalf("computeStaleCTNAT on unhealthy lease rotation: %v", err)
	}

	wantStale := []ctNATBinding{
		{
			Zone:    4,
			IsSNAT:  true,
			AddrMin: netip.MustParseAddr("203.0.113.10"),
			AddrMax: netip.MustParseAddr("203.0.113.10"),
		},
	}
	if !slices.Equal(staleOnRotate, wantStale) {
		t.Fatalf("stale on unhealthy lease rotation = %+v, want %+v", staleOnRotate, wantStale)
	}
}

func TestEncodeCTFlushProducesValidOpenFlow15Frames(t *testing.T) {
	cases := []struct {
		name     string
		zone     uint16
		addr     netip.Addr
		replyDst bool
	}{
		{"ipv4-reply-dst", 10, netip.MustParseAddr("198.51.100.1"), true},
		{"ipv4-orig-dst", 10, netip.MustParseAddr("198.51.100.1"), false},
		{"ipv6-reply-dst", 20, netip.MustParseAddr("2001:db8::1"), true},
		{"ipv6-orig-dst", 20, netip.MustParseAddr("2001:db8::1"), false},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				frame, err := marshalCTFlush(tc.zone, tc.addr, tc.replyDst)
				if err != nil {
					t.Fatalf("marshalCTFlush: %v", err)
				}

				if len(frame) < flowHeaderLength {
					t.Fatalf("frame too short: %d bytes", len(frame))
				}

				if frame[0] != openflow15.VERSION {
					t.Fatalf("version = %d, want %d", frame[0], openflow15.VERSION)
				}

				if frame[1] != openflow15.Type_Experimenter {
					t.Fatalf(
						"type = %d, want %d (Experimenter)",
						frame[1],
						openflow15.Type_Experimenter,
					)
				}

				if gotLen := int(binary.BigEndian.Uint16(frame[2:4])); gotLen != len(frame) {
					t.Fatalf("header length = %d, want %d", gotLen, len(frame))
				}
			},
		)
	}
}

func TestCTFlushFailureKeepsRulesActiveAlertsAndRetries(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			current := ovsconfig.Config{
				Socket:             "/run/openvswitch/db.sock",
				TimeoutMillis:      5000,
				StatusPollMillis:   50,
				PortRetryMaxMillis: 35000,
				Bridge:             "br-ctflush",
				DatapathType:       "netdev",
				Ports: []ovsconfig.Port{
					{Name: "p0", Type: "internal"},
				},
				OpenFlow: &ovsconfig.OpenFlowConfig{
					UpdateTimeoutMillis: 2500,
					ReconnectMaxMillis:  1000,
					Socket:              "/run/openvswitch/br-ctflush.mgmt",
				},
			}

			loader := Loader(func() (ovsconfig.Config, error) {
				return cloneOVSConfig(current), nil
			})
			mod, err := newModule(loader)
			if err != nil {
				t.Fatal(err)
			}

			mod.listen = func(
				_ monitorTarget,
				ctx context.Context,
				connected func(*tableWatch),
				_ func(string),
			) error {
				connected(nil)
				<-ctx.Done()

				return ctx.Err()
			}

			stalePair := ctNATBinding{
				Zone:    10,
				IsSNAT:  true,
				AddrMin: netip.MustParseAddr("198.51.100.1"),
				AddrMax: netip.MustParseAddr("198.51.100.1"),
			}

			var (
				mu           sync.Mutex
				setupCalls   int
				seenPending  [][]ctNATBinding
				failNextCall bool
			)

			mod.setup = func(
				ctx context.Context,
				_ ovsconfig.Config,
				_ map[string]wanstate.MemberHealth,
				_ bool,
				_ slowAlert,
			) error {
				mu.Lock()
				defer mu.Unlock()

				setupCalls++
				var pending []ctNATBinding
				if state := setupStateFromContext(ctx); state != nil {
					pending = slices.Clone(state.pendingCTFlush)
				}

				seenPending = append(seenPending, pending)
				if failNextCall {
					return openflow.NewCTFlushError([]ctNATBinding{stalePair}, net.ErrClosed)
				}

				return nil
			}

			requests := make(chan string, 32)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			env := testOVSEnv(logger, wanstate.New(), time.Hour)
			recorder := new(ovsAlertRecorder)
			env.Alerts = recorder
			env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
			if err := mod.Init(t.Context(), env); err != nil {
				t.Fatal(err)
			}

			defer func() { _ = mod.Shutdown(context.Background(), logger) }()

			// 1. Initial apply fails only at post-commit CT flush.
			mu.Lock()
			failNextCall = true
			mu.Unlock()

			_ = mod.Reconcile(t.Context(), logger)
			waitForRequestReason(t, requests, "OpenFlow monitor connected", "monitor connect")
			_ = mod.Reconcile(t.Context(), logger)
			waitForRequestReason(t, requests, "OVS configuration failed", "ct flush failure")
			synctest.Wait()

			reconcileErr := mod.Reconcile(t.Context(), logger)
			if !errors.Is(reconcileErr, net.ErrClosed) {
				t.Fatalf("reconcile error = %v, want net.ErrClosed", reconcileErr)
			}

			// New rules must stay active!
			_, outcome := mod.OpenFlowOutcome()
			if outcome != ApplyOutcomeApplied {
				t.Fatalf("OpenFlowOutcome = %v, want ApplyOutcomeApplied", outcome)
			}

			// Alert must fire for failed CT flush.
			mod.EvaluateAlerts(t.Context(), logger, time.Now())
			if !recorder.Active(ovsCTFlushAlertKind, "br-ctflush") {
				t.Fatalf("alert %q not active after CT flush failure", ovsCTFlushAlertKind)
			}

			// Stale pair must be retained in memory on the module.
			if pending := mod.getPendingCTFlush(); !slices.Equal(
				pending,
				[]ctNATBinding{stalePair},
			) {
				t.Fatalf("pendingCTFlush = %+v, want [%+v]", pending, stalePair)
			}

			// 2. Worker retries automatically after backoff (1s) without changing inputs.
			mu.Lock()
			failNextCall = false
			mu.Unlock()

			time.Sleep(time.Second)
			synctest.Wait()
			waitForRequestReason(t, requests, "OVS configuration applied", "ct flush retry ok")

			if err := mod.Reconcile(t.Context(), logger); err != nil {
				t.Fatalf("reconcile after retry = %v, want nil", err)
			}

			if pending := mod.getPendingCTFlush(); len(pending) != 0 {
				t.Fatalf("pendingCTFlush after recovery = %+v, want empty", pending)
			}

			mod.EvaluateAlerts(t.Context(), logger, time.Now())
			if recorder.Active(ovsCTFlushAlertKind, "br-ctflush") {
				t.Fatalf("alert %q remained active after CT flush recovery", ovsCTFlushAlertKind)
			}

			mu.Lock()
			gotCalls := setupCalls
			gotPending := seenPending
			mu.Unlock()

			if gotCalls < 2 {
				t.Fatalf("setupCalls = %d, want at least 2", gotCalls)
			}

			lastPending := gotPending[len(gotPending)-1]
			if !slices.Equal(lastPending, []ctNATBinding{stalePair}) {
				t.Fatalf(
					"retry did not receive pendingCTFlush: got %+v, want [%+v]",
					lastPending,
					stalePair,
				)
			}
		},
	)
}
