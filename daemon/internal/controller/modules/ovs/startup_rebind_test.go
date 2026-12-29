package ovs

// Startup lease-rebind deferral tests verify cold start immediate apply,
// preserved-switch deferral across DHCPv4, DHCPv6-PD, and next-hop MAC
// rebinding, synctest deadline expiry, and immediate apply on terminal
// acquisition, switch rule loss, port edits, and unhealthy-gated rules.
//
// Example:
//
//	preserved br-mwan + acquiring leases -> defer until leases and MACs bind

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	startupTestBridge        = "br-rebind"
	startupTestConnID        = "isp"
	startupTestIface         = "enp3s0f0s12"
	startupTestIfIndex       = 9
	startupTestPortName      = "p0"
	startupTestMTU           = 1500
	startupTestEditedMTU     = 1600
	startupTestTimeoutMillis = 5000
	startupTestPollMillis    = 50
	startupTestRetryMax      = 300000
	startupTestUpdateMillis  = 2500
	startupTestReconnect     = 1000
	startupTestMetricV4      = 2048
	startupTestMetricV6      = 1024
	startupTestDynamicPrio   = 200
	startupTestPermanentPrio = 20
	startupTestFullFlowCount = 3
	startupTestMidStep       = 2 * time.Second
	startupTestReqBuf        = 32
	startupTestMaxConverge   = 16
	startupTestIPv4Lease     = "192.0.2.13/24"
	startupTestIPv4Addr      = "192.0.2.13"
	startupTestIPv4GW        = "192.0.2.1"
	startupTestIPv6PD        = "2001:db8:100::/56"
	startupTestIPv6NPTExt    = "2001:db8:100::/64"
	startupTestIPv6NPTInt    = "fd00:100::/64"
	startupTestIPv6GW        = "fe80::1"
	startupTestV4MAC         = "00:00:5e:00:53:01"
	startupTestV6MAC         = "00:00:5e:00:53:02"
	startupTestFamilyV4      = "inet"
	startupTestFamilyV6      = "inet6"
)

type startupRebindHarness struct {
	mod             *module
	store           *wanstate.Store
	logger          *slog.Logger
	requests        chan string
	appliedConfigs  chan ovsconfig.Config
	preservedChecks chan struct{}

	mu          sync.Mutex
	settings    ovsconfig.Config
	preserved   bool
	livePortMTU int
	setupCount  int
}

func newStartupRebindHarness(
	t *testing.T,
	settings ovsconfig.Config,
	preserved bool,
) *startupRebindHarness {
	t.Helper()

	store := wanstate.New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: startupTestConnID, Name: startupTestIface, Owner: interfaceintent.OwnerMWAN},
	})

	harness := &startupRebindHarness{
		mod:             nil,
		store:           store,
		logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		requests:        make(chan string, startupTestReqBuf),
		appliedConfigs:  make(chan ovsconfig.Config, startupTestReqBuf),
		preservedChecks: make(chan struct{}, startupTestReqBuf),
		settings:        cloneOVSConfig(settings),
		preserved:       preserved,
		livePortMTU:     startupTestMTU,
		setupCount:      0,
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		harness.mu.Lock()
		defer harness.mu.Unlock()

		return cloneOVSConfig(harness.settings), nil
	})

	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	harness.wireModule(t, mod)

	return harness
}

func (h *startupRebindHarness) wireModule(t *testing.T, mod *module) {
	t.Helper()

	mod.probeNeighbor = func(context.Context, string, int, netip.Addr) error { return nil }
	mod.readPreservedSwitch = func(_ context.Context, cfg ovsconfig.Config) (bool, error) {
		h.mu.Lock()
		keep := h.preserved && startupPortsMatchMTU(cfg.Ports, h.livePortMTU)
		h.mu.Unlock()

		select {
		case h.preservedChecks <- struct{}{}:
		default:
		}

		return keep, nil
	}
	mod.setup = func(
		_ context.Context,
		cfg ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
		_ bool,
		_ slowAlert,
	) error {
		h.mu.Lock()
		h.setupCount++
		h.mu.Unlock()

		h.appliedConfigs <- cloneOVSConfig(cfg)

		return nil
	}
	stubConnectedMonitor(mod)

	env := testOVSEnv(h.logger, h.store, time.Minute)
	env.RequestReconcile = func(reason string) { sendRequestReason(h.requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	h.mod = mod
}

func (h *startupRebindHarness) close(t *testing.T) {
	t.Helper()

	shutdownCtx := context.WithoutCancel(t.Context())
	if shutdownErr := h.mod.Shutdown(shutdownCtx, h.logger); shutdownErr != nil {
		t.Errorf("shutdown OVS module: %v", shutdownErr)
	}
}

func startupPortsMatchMTU(ports []ovsconfig.Port, wantMTU int) bool {
	for _, port := range ports {
		if port.Name == startupTestPortName && (port.MTU == nil || *port.MTU != wantMTU) {
			return false
		}
	}

	return true
}

func startupRebindConfig(mtu int) ovsconfig.Config {
	portMTU := mtu

	return ovsconfig.Config{
		Bridge:             startupTestBridge,
		DatapathType:       "netdev",
		Socket:             "/tmp/unused-ovsdb.sock",
		TimeoutMillis:      startupTestTimeoutMillis,
		StatusPollMillis:   startupTestPollMillis,
		PortRetryMaxMillis: startupTestRetryMax,
		Ports: []ovsconfig.Port{
			{
				Name: startupTestPortName,
				Type: "system",
				MTU:  &portMTU,
			},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: startupTestUpdateMillis,
			ReconnectMaxMillis:  startupTestReconnect,
			Socket:              "/tmp/unused-br.mgmt",
			Mappings: map[string]config.NPTv6Translation{
				startupTestConnID: {
					InternalPrefix: netip.MustParsePrefix(startupTestIPv6NPTInt),
					ExternalSource: config.PrefixDelegated,
					ExpectedPrefix: netip.MustParsePrefix(startupTestIPv6NPTExt),
				},
			},
			Flows: []ovsconfig.Flow{
				{
					Name:     "ipv4-nat",
					Priority: startupTestDynamicPrio,
					Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
					Actions: []ovsconfig.Action{
						{
							ID: 1,
							CT: &ovsconfig.CTAction{
								Commit: true,
								NAT: &ovsconfig.CTNAT{
									Direction: "src",
									Address:   "${dhcpv4:isp}",
									PortMin:   new(uint16(1024)),
									PortMax:   new(uint16(65535)),
								},
							},
						},
						{ID: 2, SetEthDst: "${ipv4-next-hop-mac:isp}"},
					},
				},
				{
					Name:       "ipv6-out",
					Priority:   startupTestDynamicPrio,
					Connection: startupTestConnID,
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIPv6,
						IPv6Src:  "${dhcpv6-pd:isp}",
					},
					Actions: []ovsconfig.Action{
						{ID: 1, SetEthDst: "${ipv6-next-hop-mac:isp}"},
					},
				},
				{
					Name:     "permanent",
					Priority: startupTestPermanentPrio,
					Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
				},
			},
		},
	}
}

func (h *startupRebindHarness) setPreserved(value bool) {
	h.mu.Lock()
	h.preserved = value
	h.mu.Unlock()
}

func (h *startupRebindHarness) setConfig(cfg ovsconfig.Config) {
	h.mu.Lock()
	h.settings = cloneOVSConfig(cfg)
	h.mu.Unlock()
}

func (h *startupRebindHarness) retryTimerArmed() bool {
	h.mod.Lock()
	defer h.mod.Unlock()

	return h.mod.startupRetryStop != nil
}

func (h *startupRebindHarness) setupCalls() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.setupCount
}

func (h *startupRebindHarness) seedAcquiringState(v4Acq string, v6Acq string) {
	h.store.SetAssignment(startupTestConnID, "ipv4", v4Acq, "unknown", nil)
	h.store.SetAssignment(startupTestConnID, "ipv6", v6Acq, "unknown", nil)
}

func (h *startupRebindHarness) recordObservedSnapshot(
	routes []netif.CurrentRoute,
	neighbors []netif.CurrentNeighbor,
) {
	h.store.RecordObservation(netif.Event{
		Kind:         netif.EvResync,
		Iface:        startupTestIface,
		ConnectionID: startupTestConnID,
		ActualIface:  startupTestIface,
		IfIndex:      startupTestIfIndex,
		ObservedAt:   time.Now(),
		Snapshot: &netif.Snapshot{
			ConnectionID: startupTestConnID,
			Iface:        startupTestIface,
			ActualIface:  startupTestIface,
			IfIndex:      startupTestIfIndex,
			LinkUp:       true,
			Routes:       routes,
			Neighbors:    neighbors,
			ObservedAt:   time.Now(),
		},
	})
}

func (h *startupRebindHarness) bindStartupDHCPv4() {
	h.store.SetAssignment(
		startupTestConnID,
		"ipv4",
		"bound",
		"valid",
		[]interfaceintent.Assignment{
			{
				Kind:  interfaceintent.AssignmentDHCPv4,
				Value: netip.MustParsePrefix(startupTestIPv4Lease),
				Valid: true,
				Route: &interfaceintent.RouteIntent{
					Destination: netip.MustParsePrefix("0.0.0.0/0"),
					Gateway:     netip.MustParseAddr(startupTestIPv4GW),
					Metric:      startupTestMetricV4,
				},
			},
		},
	)
}

func (h *startupRebindHarness) bindStartupDHCPv6PD() {
	h.store.SetAssignment(
		startupTestConnID,
		"ipv6",
		"bound",
		"valid",
		[]interfaceintent.Assignment{
			{
				Kind:  interfaceintent.AssignmentDHCPv6IAPD,
				Value: netip.MustParsePrefix(startupTestIPv6PD),
				Valid: true,
			},
		},
	)
}

func (h *startupRebindHarness) triggerDeferral(t *testing.T) time.Time {
	t.Helper()

	err := h.mod.Reconcile(t.Context(), h.logger)
	if !errors.Is(err, errApplyPending) {
		t.Fatalf("first Reconcile error = %v, want errApplyPending", err)
	}

	waitForRequestReason(t, h.requests, "OpenFlow monitor connected", "monitor connect")

	receiveChannel(t, h.preservedChecks, "initial preservation check")
	synctest.Wait()

	h.mod.Lock()
	deadline := h.mod.startupRetryDeadline
	armed := h.mod.startupRetryStop != nil
	h.mod.Unlock()
	if !armed || deadline.IsZero() {
		t.Fatalf("startup retry timer armed=%v deadline=%v, want armed=true", armed, deadline)
	}

	if h.setupCalls() != 0 {
		t.Fatalf("setup ran %d times while preserved switch rules deferred", h.setupCalls())
	}

	return deadline
}

func (h *startupRebindHarness) convergeApply(t *testing.T, label string) ovsconfig.Config {
	t.Helper()

	var (
		applied    ovsconfig.Config
		hasApplied bool
	)

	if err := h.mod.Reconcile(t.Context(), h.logger); err != nil &&
		!errors.Is(err, errApplyPending) {
		t.Fatalf("%s initial reconcile error: %v", label, err)
	}

	for range startupTestMaxConverge {
		select {
		case cfg := <-h.appliedConfigs:
			applied = cfg
			hasApplied = true
		default:
		}

		receiveChannel(t, h.requests, label+" event")

		select {
		case cfg := <-h.appliedConfigs:
			applied = cfg
			hasApplied = true
		default:
		}

		err := h.mod.Reconcile(t.Context(), h.logger)
		if err == nil && hasApplied {
			return applied
		}

		if err != nil && !errors.Is(err, errApplyPending) {
			t.Fatalf("%s reconcile error: %v", label, err)
		}
	}

	t.Fatalf("%s did not converge to applied state", label)

	return applied
}

func TestStartupRebindColdStartAppliesImmediately(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), false)
			defer harness.close(t)

			harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)

			applied := harness.convergeApply(t, "cold-start")
			if harness.retryTimerArmed() {
				t.Fatal("cold start unexpectedly armed a startup retry timer")
			}

			if len(applied.OpenFlow.Flows) != 1 || applied.OpenFlow.Flows[0].Name != "permanent" {
				t.Fatalf(
					"cold-start installed flows = %+v, want only permanent",
					applied.OpenFlow.Flows,
				)
			}
		},
	)
}

func TestStartupRebindDefersUntilLeasesAndNextHopMACResolve(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), true)
			defer harness.close(t)

			harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)

			wantDeadline := time.Now().Add(startupTestTimeoutMillis * time.Millisecond)
			gotDeadline := harness.triggerDeferral(t)
			if !gotDeadline.Equal(wantDeadline) {
				t.Fatalf("startup deadline = %v, want %v", gotDeadline, wantDeadline)
			}

			if len(harness.requests) != 0 {
				t.Fatalf("deferral spun extra reconcile request: %q", <-harness.requests)
			}

			harness.bindStartupDHCPv4()
			harness.recordObservedSnapshot(nil, nil)
			waitForRequestReason(
				t,
				harness.requests,
				"connection observation changed",
				"observation",
			)

			if err := harness.mod.Reconcile(t.Context(), harness.logger); !errors.Is(
				err,
				errApplyPending,
			) {
				t.Fatalf("partial DHCPv4 reconcile error = %v, want errApplyPending", err)
			}

			receiveChannel(t, harness.preservedChecks, "partial DHCPv4 preservation check")

			if harness.setupCalls() != 0 {
				t.Fatalf(
					"setup ran %d times while DHCPv6-PD remained pending",
					harness.setupCalls(),
				)
			}

			v6Routes := []netif.CurrentRoute{
				{
					Family: startupTestFamilyV6,
					Dest:   "default",
					Via:    startupTestIPv6GW,
					Metric: startupTestMetricV6,
				},
			}
			harness.bindStartupDHCPv6PD()
			harness.recordObservedSnapshot(v6Routes, nil)
			waitForRequestReason(t, harness.requests, "connection observation changed", "v6 route")

			if err := harness.mod.Reconcile(t.Context(), harness.logger); !errors.Is(
				err,
				errApplyPending,
			) {
				t.Fatalf("unresolved MAC reconcile error = %v, want errApplyPending", err)
			}

			receiveChannel(t, harness.preservedChecks, "unresolved MAC preservation check")

			if harness.setupCalls() != 0 {
				t.Fatalf(
					"setup ran %d times while gateway MACs remained unresolved",
					harness.setupCalls(),
				)
			}

			harness.recordObservedSnapshot(
				v6Routes,
				[]netif.CurrentNeighbor{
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

			applied := harness.convergeApply(t, "full resolution")
			assertBoundStartupBundle(t, applied)
		},
	)
}

func assertBoundStartupBundle(t *testing.T, applied ovsconfig.Config) {
	t.Helper()

	if len(applied.OpenFlow.Flows) != startupTestFullFlowCount {
		t.Fatalf(
			"installed flow count = %d, want %d",
			len(applied.OpenFlow.Flows),
			startupTestFullFlowCount,
		)
	}

	mapping := applied.OpenFlow.Mappings[startupTestConnID]
	if mapping.ExternalPrefix.String() != startupTestIPv6NPTExt {
		t.Fatalf(
			"NPTv6 ExternalPrefix = %s, want %s",
			mapping.ExternalPrefix,
			startupTestIPv6NPTExt,
		)
	}

	hasAction := func(flowName string, predicate func(ovsconfig.Action) bool) bool {
		for _, flow := range applied.OpenFlow.Flows {
			if flow.Name != flowName {
				continue
			}

			return slices.ContainsFunc(flow.Actions, predicate)
		}

		return false
	}

	if !hasAction(
		"ipv4-nat",
		func(action ovsconfig.Action) bool {
			return action.CT != nil && action.CT.Commit && action.CT.NAT != nil &&
				action.CT.NAT.Direction == "src" && action.CT.NAT.Address == startupTestIPv4Addr
		},
	) {
		t.Fatal("ipv4-nat rule did not bind DHCPv4 address")
	}

	if !hasAction(
		"ipv4-nat",
		func(action ovsconfig.Action) bool {
			return action.SetEthDst == startupTestV4MAC
		},
	) {
		t.Fatal("ipv4-nat rule did not bind IPv4 next-hop MAC")
	}

	if !hasAction(
		"ipv6-out",
		func(action ovsconfig.Action) bool {
			return action.SetEthDst == startupTestV6MAC
		},
	) {
		t.Fatal("ipv6-out rule did not bind IPv6 next-hop MAC")
	}
}

func TestStartupRebindExpiresOnSynctestDeadline(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), true)
			defer harness.close(t)

			harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)

			deadline := harness.triggerDeferral(t)

			time.Sleep(startupTestMidStep)
			synctest.Wait()

			if len(harness.requests) != 0 || harness.setupCalls() != 0 {
				t.Fatalf(
					"startup timer fired early: requests=%d setupCalls=%d",
					len(harness.requests),
					harness.setupCalls(),
				)
			}

			time.Sleep(time.Until(deadline))
			synctest.Wait()
			waitForRequestReason(t, harness.requests, startupRebindExpiredReason, "deadline expiry")

			if err := harness.mod.Reconcile(t.Context(), harness.logger); !errors.Is(
				err,
				errApplyPending,
			) {
				t.Fatalf("post-deadline reconcile error = %v, want errApplyPending", err)
			}

			receiveChannel(t, harness.preservedChecks, "post-deadline preservation check")
			synctest.Wait()

			if harness.setupCalls() != 0 {
				t.Fatalf(
					"setup ran %d times after startup timeout; want 0 to keep installed rules",
					harness.setupCalls(),
				)
			}

			harness.mod.Lock()
			timedOut := harness.mod.startupTimeoutExceeded
			harness.mod.Unlock()
			if !timedOut {
				t.Fatal("startupTimeoutExceeded = false after startup timeout, want true")
			}

			harness.bindStartupDHCPv4()
			harness.bindStartupDHCPv6PD()
			harness.recordObservedSnapshot(
				[]netif.CurrentRoute{
					{
						Family: startupTestFamilyV6,
						Dest:   "default",
						Via:    startupTestIPv6GW,
						Metric: startupTestMetricV6,
					},
				},
				[]netif.CurrentNeighbor{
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

			applied := harness.convergeApply(t, "post-deadline dhcp resolution")
			assertBoundStartupBundle(t, applied)
		},
	)
}

func TestStartupRebindImmediateApplyOnTerminalAcquisition(t *testing.T) {
	for _, terminalState := range []string{"recovery-rejected", "expired"} {
		t.Run(
			terminalState,
			func(t *testing.T) {
				synctest.Test(
					t,
					func(t *testing.T) {
						harness := newStartupRebindHarness(
							t,
							startupRebindConfig(startupTestMTU),
							true,
						)
						defer harness.close(t)

						harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)
						harness.triggerDeferral(t)

						harness.recordObservedSnapshot(nil, nil)
						waitForRequestReason(
							t,
							harness.requests,
							"connection observation changed",
							"observed",
						)
						harness.seedAcquiringState(terminalState, terminalState)

						harness.convergeApply(t, terminalState)
					},
				)
			},
		)
	}
}

func TestStartupRebindImmediateApplyOnSwitchLossPortEditAndUnhealthy(t *testing.T) {
	t.Run(
		"switch rule loss applies immediately",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), true)
					defer harness.close(t)

					harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)
					harness.triggerDeferral(t)

					harness.setPreserved(false)
					harness.convergeApply(t, "switch rule loss")
				},
			)
		},
	)

	t.Run(
		"port config edit applies immediately",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					harness := newStartupRebindHarness(t, startupRebindConfig(startupTestMTU), true)
					defer harness.close(t)

					harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)
					harness.triggerDeferral(t)

					edited := startupRebindConfig(startupTestEditedMTU)
					harness.setConfig(edited)

					reconfigured := Loader(func() (ovsconfig.Config, error) {
						return cloneOVSConfig(edited), nil
					})
					if err := harness.mod.Reconfigure(t.Context(), reconfigured); err != nil {
						t.Fatalf("Reconfigure failed: %v", err)
					}

					applied := harness.convergeApply(t, "port config edit")
					if applied.Ports[0].MTU == nil ||
						*applied.Ports[0].MTU != startupTestEditedMTU {
						t.Fatalf(
							"applied port MTU = %v, want %d",
							applied.Ports[0].MTU,
							startupTestEditedMTU,
						)
					}
				},
			)
		},
	)

	t.Run(
		"unhealthy-gated placeholder skips deferral",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					cfg := startupRebindConfig(startupTestMTU)
					cfg.OpenFlow.Flows = []ovsconfig.Flow{
						{
							Name:     "gated-v4",
							Priority: startupTestDynamicPrio,
							Condition: &ovsconfig.Condition{
								Family:            ovsconfig.ConditionFamilyAny,
								HealthyConnection: startupTestConnID,
							},
							Actions: []ovsconfig.Action{
								{ID: 1, SetEthDst: "${ipv4-next-hop-mac:isp}"},
							},
						},
						{
							Name:     "permanent",
							Priority: startupTestPermanentPrio,
							Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
						},
					}

					harness := newStartupRebindHarness(t, cfg, true)
					defer harness.close(t)

					harness.seedAcquiringState(startupStateAcquiring, startupStateAcquiring)
					harness.store.SetHealth(map[string]wanstate.MemberHealth{
						startupTestConnID: {Verdict: wanstate.HealthUnhealthy},
					})

					harness.convergeApply(t, "unhealthy-gated")
					if len(harness.preservedChecks) != 0 {
						t.Fatal(
							"unhealthy-gated placeholder unexpectedly queried live switch preservation",
						)
					}
				},
			)
		},
	)
}

func TestSwitchPreservesManagedConfigChecksStaticFlows(t *testing.T) {
	t.Parallel()

	arpFlow := ovsconfig.Flow{
		Name:     "isp-arp-in",
		Priority: 100,
		Actions:  []ovsconfig.Action{{ID: 1, Output: "en3f0pf0sf12"}},
	}
	dhcpFlow := ovsconfig.Flow{
		Name:     "isp-dhcpv4-in",
		Priority: 100,
		Actions:  []ovsconfig.Action{{ID: 1, Output: "en3f0pf0sf12"}},
	}
	dynamicFlow := ovsconfig.Flow{
		Name:     "shared-new",
		Priority: 100,
		Actions:  []ovsconfig.Action{{ID: 1, SetEthDst: "${ipv4-next-hop-mac:isp}"}},
	}

	openFlow := &ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{arpFlow, dhcpFlow, dynamicFlow},
	}

	t.Run(
		"same config with all static flows installed preserves switch",
		func(t *testing.T) {
			t.Parallel()

			installed := map[flowIdentity]flowContents{
				{table: 0, priority: 100, match: "arp"}:  {cookie: arpFlow.Cookie()},
				{table: 0, priority: 100, match: "dhcp"}: {cookie: dhcpFlow.Cookie()},
			}
			if !switchPreservesManagedConfig(installed, openFlow) {
				t.Fatal(
					"switchPreservesManagedConfig() = false, want true when all static flows exist",
				)
			}
		},
	)

	t.Run(
		"static-to-DHCP switch missing new static DHCP flow does not defer",
		func(t *testing.T) {
			t.Parallel()

			installed := map[flowIdentity]flowContents{
				{table: 0, priority: 100, match: "arp"}: {cookie: arpFlow.Cookie()},
			}
			if switchPreservesManagedConfig(installed, openFlow) {
				t.Fatal(
					"switchPreservesManagedConfig() = true, want false when static DHCP flow is missing",
				)
			}
		},
	)

	t.Run(
		"empty switch does not defer",
		func(t *testing.T) {
			t.Parallel()

			if switchPreservesManagedConfig(nil, openFlow) {
				t.Fatal("switchPreservesManagedConfig(nil) = true, want false")
			}
		},
	)
}
