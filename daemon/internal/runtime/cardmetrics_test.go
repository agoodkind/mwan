package runtime

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestCardMetricsRunnerConfigurationAndStopLifecycle(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()

	var currentCfg *ovsconfig.Config
	runner := newCardMetricsRunner(
		logger,
		store,
		nil,
		nil,
		func() *ovsconfig.Config { return currentCfg },
		nil,
	)

	if runner.Name() != "card-metrics" {
		t.Fatalf("Name() = %q, want card-metrics", runner.Name())
	}

	if runner.Configured() {
		t.Fatal("Configured() = true with nil config, want false")
	}

	var existing cardmetrics.Snapshot
	existing.Bridge = "br-old"
	store.SetCardMetrics(&existing)

	// Starting while unconfigured clears any stale snapshot from wanstate.
	runner.Start(context.Background())

	if got := store.Snapshot().CardMetrics; got != nil {
		t.Fatalf("CardMetrics after unconfigured Start = %+v, want nil", got)
	}

	var metricsCfg ovsconfig.MetricsConfig
	metricsCfg.IntervalMillis = 1000
	var ovsCfg ovsconfig.Config
	ovsCfg.Bridge = "br-wan"
	ovsCfg.Metrics = &metricsCfg
	currentCfg = &ovsCfg

	if !runner.Configured() {
		t.Fatal("Configured() = false with IntervalMillis 1000, want true")
	}

	// Start with an already-canceled context and verify Stop exits cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	runner.Start(ctx)
	runner.Stop(context.Background())
	runner.Stop(context.Background())

	if readNil := currentOVSConfig(nil); readNil() != nil {
		t.Fatal("currentOVSConfig(nil)() != nil, want nil")
	}
}

func TestReadRuntimeCardMetricsSummarizesRulesAndReadiness(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	var connA interfaceintent.Connection
	connA.ID = connectionid.ID("isp-b")
	connA.Name = "enwan1"
	var connB interfaceintent.Connection
	connB.ID = connectionid.ID("isp-a")
	connB.Name = "enwan0"
	store.SetConnections([]interfaceintent.Connection{connA, connB})

	var snapA netif.Snapshot
	snapA.ConnectionID = "isp-a"
	snapA.Iface = "enwan0"
	snapA.ActualIface = "enwan0"
	snapA.LinkUp = true
	snapA.Addresses = []netif.CurrentAddr{
		{CIDR: "198.51.100.2/30", Family: "inet"},
		{CIDR: "2001:db8:1::2/64", Family: "inet6", Flags: netif.IFAFTentative},
	}

	var resync netif.Event
	resync.Kind = netif.EvResync
	resync.ConnectionID = "isp-a"
	resync.Iface = "enwan0"
	resync.ActualIface = "enwan0"
	resync.Snapshot = &snapA
	store.RecordObservation(resync)

	var prev cardmetrics.Snapshot
	prev.OVS = &cardmetrics.OVSSwitchMetrics{
		Tables: []cardmetrics.TableFlowMetric{
			{TableID: 0, FlowCount: 5},
			{TableID: 6, FlowCount: 9},
		},
	}
	store.SetCardMetrics(&prev)

	var ovsCfg ovsconfig.Config
	ovsCfg.OpenFlow = &ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{Name: "f1"},
			{Name: "f2"},
			{Name: "f3"},
		},
	}

	got := readRuntimeCardMetrics(&ovsCfg, store)
	if got.ExpectedRules != 3 || got.InstalledRules != 14 {
		t.Fatalf(
			"rules expected=%d installed=%d, want 3 and 14",
			got.ExpectedRules,
			got.InstalledRules,
		)
	}

	if len(got.HealthReadiness) != 2 {
		t.Fatalf("HealthReadiness len = %d, want 2", len(got.HealthReadiness))
	}

	first := got.HealthReadiness[0]
	if first.Interface != "enwan0" || !first.IPv4PresentAtStart || !first.IPv6PresentAtStart ||
		!first.IPv6Tentative {
		t.Fatalf("first readiness = %+v, want enwan0 v4+v6 tentative", first)
	}

	second := got.HealthReadiness[1]
	if second.Interface != "enwan1" || second.IPv4PresentAtStart || second.IPv6PresentAtStart ||
		second.IPv6Tentative {
		t.Fatalf("second readiness = %+v, want enwan1 empty", second)
	}
}

func TestReadBGPCardMetricsCollectsAndSortsSessions(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	if got := readBGPCardMetrics(context.Background(), nil, store); got != nil {
		t.Fatalf("empty BGP metrics = %+v, want nil", got)
	}

	var peerB bgp.SessionState
	peerB.Name = "peer-b"
	peerB.FSMState = "established"
	peerB.Established = true
	peerB.Advertised = []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8:2::/48"),
	}

	var peerA bgp.SessionState
	peerA.Name = "peer-a"
	peerA.FSMState = "active"
	peerA.Established = false

	store.SetBGPSessions("wan-b", []bgp.SessionState{peerB})
	store.SetBGPSessions("wan-a", []bgp.SessionState{peerA})

	got := readBGPCardMetrics(context.Background(), nil, store)
	if got == nil || len(got.Peers) != 2 {
		t.Fatalf("BGP metrics = %+v, want 2 peers", got)
	}

	if got.Peers[0].Address != "peer-a" || got.Peers[0].Established ||
		got.Peers[0].AdvertisedRoutes != 0 {
		t.Fatalf("peer[0] = %+v, want peer-a active 0 routes", got.Peers[0])
	}

	if got.Peers[1].Address != "peer-b" || !got.Peers[1].Established ||
		got.Peers[1].AdvertisedRoutes != 2 {
		t.Fatalf("peer[1] = %+v, want peer-b established 2 routes", got.Peers[1])
	}
}

func TestCardMetricsRunnerExportsOTLPWhenConfigured(t *testing.T) {
	t.Parallel()

	delivered := make(chan struct{}, 1)
	var requestCount atomic.Int32
	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestCount.Add(1)
			select {
			case delivered <- struct{}{}:
			default:
			}

			w.WriteHeader(http.StatusOK)
		}),
	)
	defer server.Close()

	var metricsCfg ovsconfig.MetricsConfig
	metricsCfg.IntervalMillis = 5000
	var ovsCfg ovsconfig.Config
	ovsCfg.Bridge = "br-otlp"
	ovsCfg.Metrics = &metricsCfg

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()

	var otlpSection config.MetricsSection
	otlpSection.OTLPEndpoint = server.URL
	otlpSection.OTLPInsecure = true

	runner := newCardMetricsRunner(
		logger,
		store,
		nil,
		nil,
		func() *ovsconfig.Config { return &ovsCfg },
		func() config.MetricsSection { return otlpSection },
	)

	runner.Start(context.Background())
	defer runner.Stop(context.Background())

	select {
	case <-delivered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for OTLP POST request")
	}

	if requestCount.Load() < 1 {
		t.Fatalf("OTLP request count = %d, want >= 1", requestCount.Load())
	}

	runner.Stop(context.Background())
}

func TestCardMetricsRunnerSkipsOTLPWhenEndpointEmpty(t *testing.T) {
	t.Parallel()

	var metricsCfg ovsconfig.MetricsConfig
	metricsCfg.IntervalMillis = 5000
	var ovsCfg ovsconfig.Config
	ovsCfg.Bridge = "br-no-otlp"
	ovsCfg.Metrics = &metricsCfg

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()

	runner := newCardMetricsRunner(
		logger,
		store,
		nil,
		nil,
		func() *ovsconfig.Config { return &ovsCfg },
		func() config.MetricsSection { return config.MetricsSection{} },
	)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	runner.Start(ctx)
	runner.Stop(context.Background())

	if runner.otlpPub != nil || runner.promSrv != nil {
		t.Fatal("exporters != nil with empty endpoints, want nil")
	}
}

func TestReadRuntimeCardMetricsReportsTable0RefreshCount(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	if got := readRuntimeCardMetrics(nil, store).Table0RefreshCount; got != 0 {
		t.Fatalf("initial Table0RefreshCount = %d, want 0", got)
	}

	store.RecordTable0Refresh()
	store.RecordTable0Refresh()

	runtimeMetrics := readRuntimeCardMetrics(nil, store)
	if runtimeMetrics.Table0RefreshCount != 2 {
		t.Fatalf("Table0RefreshCount = %d, want 2", runtimeMetrics.Table0RefreshCount)
	}

	var snap cardmetrics.Snapshot
	snap.Runtime = runtimeMetrics

	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal(Snapshot) failed: %v", err)
	}

	var decoded struct {
		Runtime struct {
			Table0RefreshCount uint64 `json:"table0_refresh_count"`
		} `json:"runtime"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Snapshot) failed: %v", err)
	}

	if decoded.Runtime.Table0RefreshCount != 2 {
		t.Fatalf(
			"snapshot_json runtime.table0_refresh_count = %d, want 2",
			decoded.Runtime.Table0RefreshCount,
		)
	}
}
