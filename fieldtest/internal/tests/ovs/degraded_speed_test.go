package ovs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestMultiISPDegradedSpeedSpec(t *testing.T) {
	t.Parallel()

	tc := MultiISPDegradedSpeed()

	if tc.ID != "multi-isp-degraded-speed" {
		t.Fatalf("ID = %q, want multi-isp-degraded-speed", tc.ID)
	}

	if !bytes.Equal(tc.Gateway.NetworkJSON, multiISPFailoverNetworkJSON) {
		t.Fatal("Gateway.NetworkJSON does not reuse multi_isp_failover_network.json")
	}

	if !bytes.Equal(tc.Gateway.ConfigTOML, dscpVLANSteeringConfigTOML) {
		t.Fatal("Gateway.ConfigTOML does not reuse dscp_vlan_steering_config.toml")
	}

	if !bytes.Equal(tc.BIRDConfig, dscpVLANSteeringBIRDConf) {
		t.Fatal("BIRDConfig does not reuse dscp_vlan_steering_bird.conf")
	}

	if len(tc.MTUs) != 2 || tc.MTUs[0] != 1500 || tc.MTUs[1] != 1600 {
		t.Fatalf("MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if tc.WatchNS != probeNamespace || tc.WatchedRoute != netip.MustParsePrefix("0.0.0.0/0") ||
		tc.ExpectRouteRemovalWithin != 0 {
		t.Fatalf(
			"route watch = (ns=%q route=%s within=%s), want (probe, 0.0.0.0/0, 0s)",
			tc.WatchNS,
			tc.WatchedRoute,
			tc.ExpectRouteRemovalWithin,
		)
	}

	if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows ||
		tc.Offload.MinChipSharePercent != 90 || tc.Offload.MaxStuckDropFlows != 0 {
		t.Fatalf(
			"Offload = %+v, want RequireOffloadedFlows=true MinChipShare=90 MaxStuck=0",
			tc.Offload,
		)
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.ActionCleanup == nil {
		t.Fatalf(
			"action hooks = (Action=%t Before=%t Cleanup=%t), want all true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.ActionCleanup != nil,
		)
	}

	if tc.Throughput == nil {
		t.Fatal("Throughput = nil, want non-nil")
	}

	tp := tc.Throughput
	if tp.Protocol != "tcp" || tp.ParallelStreams != 16 || tp.Duration != 60*time.Second ||
		tp.Bitrate != "" || tp.ServerNS != "isp-b" || tp.ServerBind != "198.51.103.2" ||
		tp.ClientNS != "probe" || tp.ClientBind != "" ||
		tp.TargetAddr != "198.51.103.2" || tp.UploadLink != "nic0" || tp.DownloadLink != "nic1.102" {
		t.Fatalf("Throughput = %+v, unexpected fields", tp)
	}

	wantPhases := []struct {
		name    string
		reverse bool
		bidir   bool
		port    int
	}{
		{name: "upload", reverse: false, bidir: false, port: 5321},
		{name: "download", reverse: true, bidir: false, port: 5322},
		{name: "bidirectional", reverse: false, bidir: true, port: 5323},
	}

	if len(tp.Phases) != len(wantPhases) {
		t.Fatalf("len(Phases) = %d, want %d", len(tp.Phases), len(wantPhases))
	}

	for idx, want := range wantPhases {
		got := tp.Phases[idx]
		if got.Name != want.name || got.Reverse != want.reverse ||
			got.Bidirectional != want.bidir || got.Port != want.port {
			t.Fatalf("Phases[%d] = %+v, want %+v", idx, got, want)
		}
	}
}

func TestMultiISPDegradedSpeedPortsUniqueAcrossPhasesAndMTUs(t *testing.T) {
	t.Parallel()

	tc := MultiISPDegradedSpeed()
	seen := make(map[int]string)

	for mtuIdx, mtu := range tc.MTUs {
		for _, phase := range tc.Throughput.Phases {
			port := runner.ResolveThroughputPort(*tc.Throughput, phase, mtuIdx)
			if port <= 0 {
				t.Fatalf("mtu=%d phase=%s resolved invalid port %d", mtu, phase.Name, port)
			}

			if prev, exists := seen[port]; exists {
				t.Fatalf(
					"duplicate port %d for mtu=%d phase=%s (already used by %s)",
					port,
					mtu,
					phase.Name,
					prev,
				)
			}

			seen[port] = phase.Name
		}
	}

	wantPorts := []int{5321, 5322, 5323, 5331, 5332, 5333}
	if len(seen) != len(wantPorts) {
		t.Fatalf("unique port count = %d, want %d", len(seen), len(wantPorts))
	}

	for _, want := range wantPorts {
		if _, ok := seen[want]; !ok {
			t.Fatalf("missing expected port %d in resolved port set %v", want, seen)
		}
	}
}

type degradedLoopbackOp struct {
	ns      string
	addr    netip.Prefix
	present bool
}

type fakeDegradedSpeedHost struct {
	runner.Host
	mu                  sync.Mutex
	ispAV4Present       bool
	ispAV6Present       bool
	loopbackOps         []degradedLoopbackOp
	throughputPorts     []int
	blockedDuringInvoke []bool
	failOnPort          int
	failErr             error
}

func newFakeDegradedSpeedHost() *fakeDegradedSpeedHost {
	return &fakeDegradedSpeedHost{
		ispAV4Present: true,
		ispAV6Present: true,
	}
}

func (h *fakeDegradedSpeedHost) VerifyMgmtRoute(string, []string) error { return nil }

func (h *fakeDegradedSpeedHost) SetupNetwork(
	context.Context,
	[]runner.HostPort,
) (runner.Undo, error) {
	return func(context.Context) error { return nil }, nil
}

func (h *fakeDegradedSpeedHost) StartBIRD(
	context.Context,
	string,
	[]byte,
) (runner.Undo, error) {
	return func(context.Context) error { return nil }, nil
}

func (h *fakeDegradedSpeedHost) WaitRoute(
	context.Context,
	string,
	netip.Prefix,
) error {
	return nil
}

func (h *fakeDegradedSpeedHost) LinkSpeedMbps(string, string) (uint32, error) { return 25000, nil }

func (h *fakeDegradedSpeedHost) SetMTU(string, string, int) (int, error) { return 1500, nil }

func (h *fakeDegradedSpeedHost) LinkCounters(string, string) (runner.LinkStats, error) {
	return runner.LinkStats{}, nil
}

func (h *fakeDegradedSpeedHost) ResourceSnapshot() (runner.HostResourceSnapshot, error) {
	return runner.HostResourceSnapshot{
		TotalTicks:    200,
		IdleTicks:     100,
		MemTotalBytes: 32768 * 1024 * 1024,
		MemUsedBytes:  4096 * 1024 * 1024,
	}, nil
}

func (h *fakeDegradedSpeedHost) WatchRoute(
	ctx context.Context,
	_ string,
	_ netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	events := make(chan runner.RouteEvent)
	go func() {
		<-ctx.Done()
		close(events)
	}()

	return events, nil
}

func (h *fakeDegradedSpeedHost) SetLoopbackAddr(
	_ context.Context,
	nsName string,
	addr netip.Prefix,
	present bool,
) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.loopbackOps = append(
		h.loopbackOps,
		degradedLoopbackOp{
			ns:      nsName,
			addr:    addr,
			present: present,
		},
	)

	if nsName == ispANamespace {
		if addr.Addr().Is4() {
			h.ispAV4Present = present
		} else {
			h.ispAV6Present = present
		}
	}

	return nil
}

func (h *fakeDegradedSpeedHost) RunThroughput(
	_ context.Context,
	spec runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	h.mu.Lock()
	h.throughputPorts = append(h.throughputPorts, spec.Port)
	h.blockedDuringInvoke = append(h.blockedDuringInvoke, !h.ispAV4Present && !h.ispAV6Present)
	failOnPort := h.failOnPort
	failErr := h.failErr
	h.mu.Unlock()

	if failOnPort > 0 && spec.Port == failOnPort {
		return runner.ThroughputReport{}, failErr
	}

	switch {
	case spec.Bidirectional:
		return runner.ThroughputReport{
			Protocol:        spec.Protocol,
			DurationSeconds: 60.0,
			UploadMbps:      14000.0,
			DownloadMbps:    14200.0,
			TotalMbps:       28200.0,
			UploadPPS:       1160000.0,
			DownloadPPS:     1180000.0,
			TotalPPS:        2340000.0,
		}, nil
	case spec.Reverse:
		return runner.ThroughputReport{
			Protocol:        spec.Protocol,
			DurationSeconds: 60.0,
			DownloadMbps:    18500.0,
			TotalMbps:       18500.0,
			DownloadPPS:     1540000.0,
			TotalPPS:        1540000.0,
		}, nil
	default:
		return runner.ThroughputReport{
			Protocol:        spec.Protocol,
			DurationSeconds: 60.0,
			UploadMbps:      18200.0,
			TotalMbps:       18200.0,
			UploadPPS:       1510000.0,
			TotalPPS:        1510000.0,
		}, nil
	}
}

type fakeDegradedSpeedGateway struct {
	runner.Gateway
	host        *fakeDegradedSpeedHost
	networkHash string
	seq         atomic.Uint64
}

func newFakeDegradedSpeedGateway(
	host *fakeDegradedSpeedHost,
	networkJSON []byte,
) *fakeDegradedSpeedGateway {
	sum := sha256.Sum256(networkJSON)

	return &fakeDegradedSpeedGateway{
		host:        host,
		networkHash: hex.EncodeToString(sum[:]),
	}
}

func (g *fakeDegradedSpeedGateway) InstallConfig(
	context.Context,
	runner.GatewayConfig,
) (runner.Undo, error) {
	return func(context.Context) error { return nil }, nil
}

func (g *fakeDegradedSpeedGateway) LoadedNetworkHash(context.Context) (string, error) {
	return g.networkHash, nil
}

func (g *fakeDegradedSpeedGateway) WaitHealthy(context.Context) error { return nil }

func (g *fakeDegradedSpeedGateway) FlushDatapathFlows(context.Context) error { return nil }

func (g *fakeDegradedSpeedGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	return runner.BGPStatus{
		Announcing:     true,
		AllEstablished: true,
		Peers: []runner.BGPPeerStatus{
			{Address: "10.0.0.2", AFI: "ipv4", SessionState: "ESTABLISHED", Established: true},
			{Address: "fd00:10::2", AFI: "ipv6", SessionState: "ESTABLISHED", Established: true},
		},
	}, nil
}

func (g *fakeDegradedSpeedGateway) CardMetrics(
	context.Context,
) (runner.CardMetricsSample, error) {
	seq := g.seq.Add(1)

	return runner.CardMetricsSample{
		SampleSequence:           seq,
		ChipSharePercent:         96,
		ChipShareMeasured:        true,
		DPFlowsTotal:             32,
		DPFlowsOffloaded:         32,
		DPFlowsOffloadedMeasured: true,
		StuckDropFlows:           0,
		StuckDropFlowsMeasured:   true,
	}, nil
}

func (g *fakeDegradedSpeedGateway) ProviderStatuses(
	context.Context,
) ([]runner.ProviderStatus, error) {
	g.host.mu.Lock()
	ispAV4 := g.host.ispAV4Present
	ispAV6 := g.host.ispAV6Present
	g.host.mu.Unlock()

	return []runner.ProviderStatus{
		{
			Name:        ispANamespace,
			LinkUp:      true,
			IPv4Healthy: ispAV4,
			IPv6Healthy: ispAV6,
		},
		{
			Name:        ispBNamespace,
			LinkUp:      true,
			IPv4Healthy: true,
			IPv6Healthy: true,
		},
	}, nil
}

func TestMultiISPDegradedSpeedRunOrderAndCleanup(t *testing.T) {
	t.Parallel()

	tc := MultiISPDegradedSpeed()
	host := newFakeDegradedSpeedHost()
	gw := newFakeDegradedSpeedGateway(host, tc.Gateway.NetworkJSON)

	results := runner.Run(
		t.Context(),
		tc,
		runner.RunOptions{Settle: time.Nanosecond},
		host,
		gw,
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 2 {
		t.Fatalf("len(results) = %d, want 2", len(results))
	}

	for idx, wantMTU := range []int{1500, 1600} {
		res := results[idx]
		if res.MTU != wantMTU || res.Status != runner.StatusPass {
			t.Fatalf(
				"results[%d] = (mtu=%d status=%q reason=%q), want (mtu=%d pass)",
				idx,
				res.MTU,
				res.Status,
				res.Reason,
				wantMTU,
			)
		}

		if res.Throughput == nil || len(res.Throughput.Phases) != 3 {
			t.Fatalf("results[%d].Throughput = %+v, want 3 phases", idx, res.Throughput)
		}
	}

	wantPorts := []int{5321, 5322, 5323, 5331, 5332, 5333}
	if len(host.throughputPorts) != len(wantPorts) {
		t.Fatalf("throughputPorts = %v, want %v", host.throughputPorts, wantPorts)
	}

	for idx, wantPort := range wantPorts {
		if host.throughputPorts[idx] != wantPort {
			t.Fatalf("throughputPorts[%d] = %d, want %d", idx, host.throughputPorts[idx], wantPort)
		}

		if !host.blockedDuringInvoke[idx] {
			t.Fatalf("isp-a was not blocked during throughput phase %d (port %d)", idx, wantPort)
		}
	}

	// Each MTU pass removes 2 health targets before traffic and restores 2 on exit.
	if len(host.loopbackOps) != 8 {
		t.Fatalf("loopbackOps len = %d, want 8 (%+v)", len(host.loopbackOps), host.loopbackOps)
	}

	if !host.ispAV4Present || !host.ispAV6Present {
		t.Fatalf(
			"post-run isp-a health targets = (v4=%t v6=%t), want both restored",
			host.ispAV4Present,
			host.ispAV6Present,
		)
	}
}

func TestMultiISPDegradedSpeedCleanupOnThroughputError(t *testing.T) {
	t.Parallel()

	tc := MultiISPDegradedSpeed()
	tc.MTUs = []int{mtuStandard}
	host := newFakeDegradedSpeedHost()
	host.failOnPort = degradedSpeedDownloadPort
	host.failErr = errors.New("iperf3 download failed")
	gw := newFakeDegradedSpeedGateway(host, tc.Gateway.NetworkJSON)

	results := runner.Run(
		t.Context(),
		tc,
		runner.RunOptions{Settle: time.Nanosecond},
		host,
		gw,
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 1 || results[0].Status != runner.StatusNotMeasured {
		t.Fatalf("results = %+v, want 1 not_measured result", results)
	}

	if !host.ispAV4Present || !host.ispAV6Present {
		t.Fatalf(
			"post-error isp-a health targets = (v4=%t v6=%t), want both restored by cleanup",
			host.ispAV4Present,
			host.ispAV6Present,
		)
	}
}

func TestMultiISPDegradedSpeedEvaluation(t *testing.T) {
	t.Parallel()

	tc := MultiISPDegradedSpeed()

	goodPhases := func() []runner.ThroughputPhaseReport {
		return []runner.ThroughputPhaseReport{
			{
				Name: phaseNameUpload,
				Report: runner.ThroughputReport{
					Protocol:        protocolNameTCP,
					DurationSeconds: 60.0,
					UploadMbps:      18200.0,
					TotalMbps:       18200.0,
					UploadPPS:       1510000.0,
					TotalPPS:        1510000.0,
				},
			},
			{
				Name: phaseNameDownload,
				Report: runner.ThroughputReport{
					Protocol:        protocolNameTCP,
					DurationSeconds: 60.0,
					DownloadMbps:    18500.0,
					TotalMbps:       18500.0,
					DownloadPPS:     1540000.0,
					TotalPPS:        1540000.0,
				},
			},
			{
				Name: phaseNameBidirectional,
				Report: runner.ThroughputReport{
					Protocol:        protocolNameTCP,
					DurationSeconds: 60.0,
					UploadMbps:      14000.0,
					DownloadMbps:    14200.0,
					TotalMbps:       28200.0,
					UploadPPS:       1160000.0,
					DownloadPPS:     1180000.0,
					TotalPPS:        2340000.0,
				},
			},
		}
	}

	buildThroughput := func(phases []runner.ThroughputPhaseReport) *runner.ThroughputReport {
		return &runner.ThroughputReport{
			Protocol:        protocolNameTCP,
			DurationSeconds: 180.0,
			UploadMbps:      14000.0,
			DownloadMbps:    14200.0,
			TotalMbps:       28200.0,
			UploadPPS:       1160000.0,
			DownloadPPS:     1180000.0,
			TotalPPS:        2340000.0,
			Phases:          phases,
		}
	}

	baseCardMetrics := func(chipShare uint32, stuckDrops uint32) *runner.CardMetricsReport {
		return &runner.CardMetricsReport{
			Before: runner.CardMetricsSample{SampleSequence: 1},
			After: runner.CardMetricsSample{
				SampleSequence:           40,
				ChipSharePercent:         chipShare,
				ChipShareMeasured:        true,
				DPFlowsTotal:             32,
				DPFlowsOffloaded:         32,
				DPFlowsOffloadedMeasured: true,
				StuckDropFlows:           stuckDrops,
				StuckDropFlowsMeasured:   true,
			},
		}
	}

	zeroDownloadPPS := goodPhases()
	zeroDownloadPPS[1].Report.DownloadPPS = 0
	zeroDownloadPPS[1].Report.TotalPPS = 0

	zeroBidirDownload := goodPhases()
	zeroBidirDownload[2].Report.DownloadMbps = 0
	zeroBidirDownload[2].Report.DownloadPPS = 0

	cases := []struct {
		name         string
		phases       []runner.ThroughputPhaseReport
		chipShare    uint32
		stuckDrops   uint32
		routeRemoved bool
		wantStatus   runner.Status
	}{
		{
			name:         "passes with non-zero phases 95 percent offload and intact route",
			phases:       goodPhases(),
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusPass,
		},
		{
			name:         "fails when a phase reports zero PPS",
			phases:       zeroDownloadPPS,
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when bidirectional phase misses download direction",
			phases:       zeroBidirDownload,
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when chip share drops below 90 percent",
			phases:       goodPhases(),
			chipShare:    89,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when stuck drop flows appear",
			phases:       goodPhases(),
			chipShare:    96,
			stuckDrops:   1,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when BGP default route disappears",
			phases:       goodPhases(),
			chipShare:    96,
			stuckDrops:   0,
			routeRemoved: true,
			wantStatus:   runner.StatusFail,
		},
	}

	for _, item := range cases {
		t.Run(
			item.name,
			func(t *testing.T) {
				t.Parallel()

				res := runner.EvaluateThroughput(
					tc,
					mtuStandard,
					buildThroughput(item.phases),
					item.routeRemoved,
					39,
					nil,
					baseCardMetrics(item.chipShare, item.stuckDrops),
				)

				if res.Status != item.wantStatus {
					t.Fatalf("Status = %q (%s), want %q", res.Status, res.Reason, item.wantStatus)
				}
			},
		)
	}
}
