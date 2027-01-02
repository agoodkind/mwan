package api_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/nptv6"
	"goodkind.io/mwan/core/wanstate"
)

type fakeStatus struct {
	snap      wanstate.Snapshot
	hasSnap   bool
	fwd       forwarding.FamilyStatus
	dataplane string
	events    chan wanstate.Event
}

func (f *fakeStatus) Snapshot() (wanstate.Snapshot, bool) {
	return f.snap, f.hasSnap
}

func (f *fakeStatus) ForwardingStatus() forwarding.FamilyStatus {
	return f.fwd
}

func (f *fakeStatus) DataplaneName() string {
	return f.dataplane
}

func (f *fakeStatus) SubscribeEvents() (<-chan wanstate.Event, func()) {
	return f.events, func() {}
}

type fakeBGP struct {
	status      api.BGPStatus
	established bool
	announced   int
	withdrawn   int
	reconciled  []forwarding.FamilyStatus
	err         error
}

func (f *fakeBGP) Status(context.Context) api.BGPStatus { return f.status }
func (f *fakeBGP) IsEstablished(context.Context) bool   { return f.established }
func (f *fakeBGP) AnnounceDefault() error {
	f.announced++

	return f.err
}

func (f *fakeBGP) WithdrawDefault() error {
	f.withdrawn++

	return f.err
}
func (f *fakeBGP) SetDefaultAnnouncements(bool, bool) error { return f.err }
func (f *fakeBGP) ReconcileForwarding(_ context.Context, ipv4, ipv6 forwarding.Status) error {
	f.reconciled = append(f.reconciled, forwarding.FamilyStatus{IPv4: ipv4, IPv6: ipv6})

	return f.err
}

type fakeMetrics struct {
	configured bool
	snap       *cardmetrics.Snapshot
}

func (f fakeMetrics) CardMetricsConfigured() bool                { return f.configured }
func (f fakeMetrics) CardMetricsSnapshot() *cardmetrics.Snapshot { return f.snap }

type fakeRules struct {
	configured bool
	bridge     string
	rules      []dataplane.Rule
	err        error
}

func (f fakeRules) ReadRules(context.Context) (bool, string, []dataplane.Rule, error) {
	return f.configured, f.bridge, f.rules, f.err
}

type fakePinger struct {
	got api.PingRequest
	res api.PingResult
	err error
}

func (f *fakePinger) Ping(_ context.Context, req api.PingRequest) (api.PingResult, error) {
	f.got = req

	return f.res, f.err
}

type fakeSysInfo struct {
	info api.SystemInfo
	err  error
}

func (f fakeSysInfo) ReadSystemInfo(context.Context) (api.SystemInfo, error) {
	return f.info, f.err
}

type fakeManifest struct {
	state api.ConfigState
}

func (f fakeManifest) ReadConfigState(context.Context) api.ConfigState { return f.state }

type fakeUnits struct {
	failed []string
	err    error
}

func (f fakeUnits) FailedUnits(context.Context) ([]string, error) { return f.failed, f.err }

func TestServiceAllHandlers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	events := make(chan wanstate.Event, 1)
	events <- wanstate.Event{Kind: wanstate.EventConfigChanged}

	status := &fakeStatus{
		hasSnap:   true,
		dataplane: "ovs",
		fwd: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusDown,
		},
		events: events,
		snap: wanstate.Snapshot{
			Connections: map[string]wanstate.ConnectionState{
				"isp1": {ActualName: "enwan0", LinkState: "up"},
			},
			Health: map[string]wanstate.MemberHealth{
				"isp1": {
					Verdict:   wanstate.HealthHealthy,
					V4Verdict: wanstate.HealthHealthy,
					V6Verdict: wanstate.HealthUnhealthy,
				},
			},
			Routing: map[string]wanstate.MemberRouting{
				"isp1": {V4Ready: true, V6Ready: false},
			},
			NPTPolicies: map[string]nptv6.PrefixPair{
				"isp1": {External: netip.MustParsePrefix("2001:db8::/56")},
			},
		},
	}

	bgp := &fakeBGP{
		status: api.BGPStatus{
			Announcing:   true,
			AnnouncingV4: true,
			Peers:        []api.BGPPeerStatus{{Address: "192.0.2.1", Established: true}},
		},
		established: true,
	}
	pinger := &fakePinger{res: api.PingResult{PacketsReceived: 2}}
	fixedNow := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	svc := api.NewService(
		nil,
		api.Dependencies{
			Status: status,
			BGP:    bgp,
			Metrics: fakeMetrics{
				configured: true,
				snap:       &cardmetrics.Snapshot{Bridge: "br-wan"},
			},
			Rules: fakeRules{
				configured: true,
				bridge:     "br-wan",
				rules:      []dataplane.Rule{{Name: "r1"}},
			},
			Pinger:             pinger,
			SystemInfo:         fakeSysInfo{info: api.SystemInfo{Hostname: "gw1"}},
			ConfigManifest:     fakeManifest{state: api.ConfigState{ConfigHash: "abc"}},
			Units:              fakeUnits{failed: []string{"foo.service"}},
			Role:               "wan",
			AnnounceIPv4:       true,
			AnnounceIPv6:       false,
			RequireAllFamilies: true,
			Now:                func() time.Time { return fixedNow },
		},
	)

	health := svc.GetHealth(ctx)
	if !health.IPv4OK || health.IPv6OK {
		t.Fatalf(
			"GetHealth forwarding = (%v, %v), want (true, false)",
			health.IPv4OK,
			health.IPv6OK,
		)
	}

	if len(health.FailedUnits) != 1 || health.FailedUnits[0] != "foo.service" {
		t.Fatalf("GetHealth failed units = %v, want [foo.service]", health.FailedUnits)
	}

	if _, err := svc.Ping(
		ctx,
		api.PingRequest{Target: "   "},
	); !errors.Is(err, api.ErrInvalidArgument) {
		t.Fatalf("Ping empty target err = %v, want ErrInvalidArgument", err)
	}

	pingRes, err := svc.Ping(ctx, api.PingRequest{Target: "1.1.1.1", BindInterface: " enwan0 "})
	if err != nil || !pingRes.Success || pingRes.PacketsReceived != 2 {
		t.Fatalf("Ping = (%+v, %v), want success with 2 packets", pingRes, err)
	}

	if pinger.got.BindInterface != "enwan0" || pinger.got.Count != 2 {
		t.Fatalf("Ping params = %+v, want trimmed iface and default count 2", pinger.got)
	}

	cfgState := svc.GetConfigState(ctx)
	if cfgState.ConfigHash != "abc" || cfgState.LastChangeEpoch != fixedNow.Unix() {
		t.Fatalf("GetConfigState = %+v", cfgState)
	}

	sysInfo, err := svc.GetSystemInfo(ctx)
	if err != nil || sysInfo.Hostname != "gw1" {
		t.Fatalf("GetSystemInfo = (%+v, %v)", sysInfo, err)
	}

	bgpStatus, err := svc.GetBGPStatus(ctx)
	if err != nil || !bgpStatus.AllEstablished || len(bgpStatus.Peers) != 1 {
		t.Fatalf("GetBGPStatus = (%+v, %v)", bgpStatus, err)
	}

	annRes, err := svc.AnnounceRoutes(ctx)
	if err != nil || !annRes.Success || len(bgp.reconciled) != 1 {
		t.Fatalf("AnnounceRoutes = (%+v, %v), reconciled=%d", annRes, err, len(bgp.reconciled))
	}

	withdrawRes, err := svc.WithdrawRoutes(ctx)
	if err != nil || !withdrawRes.Success || bgp.withdrawn != 1 {
		t.Fatalf("WithdrawRoutes = (%+v, %v), withdrawn=%d", withdrawRes, err, bgp.withdrawn)
	}

	svc.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	if len(bgp.reconciled) != 1 {
		t.Fatalf("manual withdraw did not suppress ReconcileForwarding: %+v", bgp.reconciled)
	}

	fullStatus := svc.GetStatus(ctx)
	if fullStatus.Role != "wan" || fullStatus.Dataplane != "ovs" || len(fullStatus.Providers) != 1 {
		t.Fatalf("GetStatus = %+v", fullStatus)
	}

	if fullStatus.Providers[0].DelegatedPrefix != "2001:db8::/56" {
		t.Fatalf(
			"delegated prefix = %q, want 2001:db8::/56",
			fullStatus.Providers[0].DelegatedPrefix,
		)
	}

	rulesReport, err := svc.GetOVSRules(ctx)
	if err != nil || !rulesReport.Configured || len(rulesReport.Rules) != 1 {
		t.Fatalf("GetOVSRules = (%+v, %v)", rulesReport, err)
	}

	metricsReport, err := svc.GetCardMetrics(ctx)
	if err != nil || !metricsReport.Configured || !metricsReport.Available ||
		metricsReport.SnapshotJSON == "" {
		t.Fatalf("GetCardMetrics = (%+v, %v)", metricsReport, err)
	}

	stream, unsub := svc.WatchEvents()
	defer unsub()

	ev := <-stream
	if ev.Kind != wanstate.EventConfigChanged {
		t.Fatalf("WatchEvents got %v, want EventConfigChanged", ev.Kind)
	}
}

func TestServiceUnavailableWhenUnwired(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	svc := api.NewService(nil, api.Dependencies{})

	if _, err := svc.GetBGPStatus(ctx); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("GetBGPStatus err = %v, want ErrUnavailable", err)
	}

	if _, err := svc.AnnounceRoutes(ctx); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("AnnounceRoutes err = %v, want ErrUnavailable", err)
	}

	if _, err := svc.WithdrawRoutes(ctx); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("WithdrawRoutes err = %v, want ErrUnavailable", err)
	}

	if _, err := svc.GetSystemInfo(ctx); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("GetSystemInfo err = %v, want ErrUnavailable", err)
	}
}
