package runner_test

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errUnexpectedGatewayCall = errors.New("unexpected gateway or BIRD call during SkipGateway run")

type mtuCall struct {
	link string
	mtu  int
}

type stubSpeedHost struct {
	counterCalls    int
	resourceCalls   int
	mtuCalls        []mtuCall
	throughput      runner.ThroughputReport
	throughputCalls []runner.ThroughputSpec
	phaseReports    []runner.ThroughputReport
}

func (s *stubSpeedHost) VerifyMgmtRoute(string, []string) error { return nil }

func (s *stubSpeedHost) SetupNetwork(context.Context, []runner.HostPort) (runner.Undo, error) {
	return func(context.Context) error { return nil }, nil
}

func (s *stubSpeedHost) StartBIRD(context.Context, string, []byte) (runner.Undo, error) {
	return nil, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) ReconfigureBIRD(context.Context, string, []byte) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) StartDHCPv4Server(
	context.Context,
	runner.DHCPv4ServerSpec,
) (runner.Undo, error) {
	return nil, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) SetDHCPv4Delay(time.Duration) {}

func (s *stubSpeedHost) SetDHCPv4ClientIP(netip.Addr) {}

func (s *stubSpeedHost) WaitDHCPv4ClientIP(context.Context, netip.Addr) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) WaitDHCPv4Renewal(context.Context, netip.Addr) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) StartDHCPv6Server(
	context.Context,
	runner.DHCPv6ServerSpec,
) (runner.Undo, error) {
	return nil, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) SetDHCPv6Prefix(netip.Prefix) {}

func (s *stubSpeedHost) WaitDHCPv6Prefix(context.Context, netip.Prefix) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) WaitRoute(context.Context, string, netip.Prefix) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) LinkSpeedMbps(string, string) (uint32, error) { return 25000, nil }

func (s *stubSpeedHost) SetMTU(_ string, link string, mtu int) (int, error) {
	s.mtuCalls = append(s.mtuCalls, mtuCall{link: link, mtu: mtu})
	if link == "vxlan0" {
		return 1450, nil
	}

	return 1500, nil
}

func (s *stubSpeedHost) SetLinkMAC(context.Context, string, string, string) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) SetLoopbackAddr(context.Context, string, netip.Prefix, bool) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) LinkCounters(string, string) (runner.LinkStats, error) {
	s.counterCalls++
	base := uint64(s.counterCalls) * 1000

	return runner.LinkStats{
		TxPackets: base,
		RxPackets: base,
		TxBytes:   base * 1500,
		RxBytes:   base * 1500,
	}, nil
}

func (s *stubSpeedHost) ResourceSnapshot() (runner.HostResourceSnapshot, error) {
	s.resourceCalls++
	if s.resourceCalls%2 == 1 {
		return runner.HostResourceSnapshot{
			TotalTicks:    1000,
			IdleTicks:     800,
			MemTotalBytes: 32768 * 1024 * 1024,
			MemUsedBytes:  4096 * 1024 * 1024,
		}, nil
	}

	return runner.HostResourceSnapshot{
		TotalTicks:    1200,
		IdleTicks:     850,
		MemTotalBytes: 32768 * 1024 * 1024,
		MemUsedBytes:  5120 * 1024 * 1024,
	}, nil
}

func (s *stubSpeedHost) WatchRoute(
	context.Context,
	string,
	netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	return nil, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) RunStreams(
	context.Context,
	[]runner.Stream,
	int,
	chan<- struct{},
	<-chan struct{},
) ([]runner.StreamReport, error) {
	return nil, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) RunThroughput(
	_ context.Context,
	spec runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	idx := len(s.throughputCalls)
	s.throughputCalls = append(s.throughputCalls, spec)
	if idx < len(s.phaseReports) {
		return s.phaseReports[idx], nil
	}

	return s.throughput, nil
}

func (s *stubSpeedHost) SendAndVerifyICMPv6Error(
	context.Context,
	runner.ICMPv6ErrorSpec,
) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) SendICMPv6ErrorFlood(
	context.Context,
	runner.ICMPv6ErrorSpec,
	int,
	time.Duration,
) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) SendAndVerifyFragmentedUDP(
	context.Context,
	runner.FragmentedUDPSpec,
) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) SendMultiTupleUDP(
	context.Context,
	runner.MultiTupleUDPSpec,
) error {
	return errUnexpectedGatewayCall
}

func (s *stubSpeedHost) RunUDPEchoBurst(
	context.Context,
	runner.UDPEchoBurstSpec,
) (runner.UDPEchoBurstReport, error) {
	return runner.UDPEchoBurstReport{}, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) RunWeightedLB(
	context.Context,
	runner.WeightedLBSpec,
) (runner.WeightedLBReport, error) {
	return runner.WeightedLBReport{}, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) RunTCPChurn(
	context.Context,
	runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	return runner.TCPChurnReport{}, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) RunColdTCP(
	context.Context,
	runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	return runner.ColdTCPReport{}, errUnexpectedGatewayCall
}

func (s *stubSpeedHost) OpenActiveTCP(
	context.Context,
	runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	return nil, errUnexpectedGatewayCall
}

type forbiddenGateway struct{}

func (forbiddenGateway) InstallConfig(context.Context, runner.GatewayConfig) (runner.Undo, error) {
	return nil, errUnexpectedGatewayCall
}

func (forbiddenGateway) LoadedNetworkHash(context.Context) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) WaitHealthy(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) CardMetrics(context.Context) (runner.CardMetricsSample, error) {
	return runner.CardMetricsSample{}, errUnexpectedGatewayCall
}

func (forbiddenGateway) RestartDaemon(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) StopDaemon(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) KillDaemon(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) FreezeDaemon(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) ThawDaemon(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) RestartOVS(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) CheckNetwork(context.Context, []byte) (string, error) {
	return "", errors.New("unexpected CheckNetwork call")
}

func (forbiddenGateway) ReloadDaemon(context.Context, *runner.GatewayConfig) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	return runner.BGPStatus{}, errUnexpectedGatewayCall
}

func (forbiddenGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	return nil, errUnexpectedGatewayCall
}

func (forbiddenGateway) DumpFlows(context.Context, string) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) DumpGroups(context.Context, string) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) DumpConntrack(context.Context) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) PortPhyCounters(
	context.Context,
	[]string,
) (map[string]runner.PortPhyCounters, error) {
	return nil, errUnexpectedGatewayCall
}

func (forbiddenGateway) SwapDaemonBinary(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) RollbackDaemonBinary(context.Context) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) CleanupDaemonBinary(context.Context) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) RebootCard(context.Context) error { return errUnexpectedGatewayCall }

func (forbiddenGateway) BootID(context.Context) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) CheckSystemdOrderingCycles(context.Context) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) GetOVSOtherConfig(context.Context, string) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) GetOVSInterfaceOption(context.Context, string, string) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) SetPMDCores(context.Context, string, int) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) SetOVSOtherConfig(context.Context, string, string) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) RestoreOVSGroups(context.Context, string, []string) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) FlushDatapathFlows(context.Context) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) DumpDatapathFlows(context.Context) (string, error) {
	return "", errUnexpectedGatewayCall
}

func (forbiddenGateway) SetOVSPortState(context.Context, string, string, bool) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) RestoreOVSFlows(context.Context, string, []string) error {
	return errUnexpectedGatewayCall
}

func (forbiddenGateway) ReadOVSLogTail(context.Context, int) (string, error) {
	return "", errUnexpectedGatewayCall
}

func TestRunSkipGatewayBridgeCeiling(t *testing.T) {
	t.Parallel()

	mockHost := &stubSpeedHost{
		throughput: runner.ThroughputReport{
			Protocol:        "tcp",
			DurationSeconds: 10.0,
			UploadMbps:      18500.0,
			DownloadMbps:    18400.0,
			TotalMbps:       36900.0,
			UploadPPS:       1540000.0,
			DownloadPPS:     1530000.0,
			TotalPPS:        3070000.0,
		},
	}

	testCase := runner.Test{
		ID:          "bridge-ceiling",
		SkipGateway: true,
		Ports: []runner.HostPort{
			{Namespace: "probe", Link: "nic0"},
			{Namespace: "isp", Link: "nic1"},
		},
		MTUs: []int{1500, 1600},
		Throughput: &runner.ThroughputSpec{
			Protocol:        "tcp",
			Bidirectional:   true,
			ParallelStreams: 16,
			Duration:        10 * time.Second,
			ServerNS:        "isp",
			ServerBind:      "10.99.0.1",
			ClientNS:        "probe",
			TargetAddr:      "10.99.0.1",
			Port:            5201,
			UploadLink:      "nic0",
			DownloadLink:    "nic1",
		},
	}

	results := runner.Run(
		context.Background(),
		testCase,
		runner.RunOptions{},
		mockHost,
		forbiddenGateway{},
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 2 {
		t.Fatalf("len(results) = %d, want 2", len(results))
	}

	for idx, wantMTU := range []int{1500, 1600} {
		res := results[idx]
		if res.MTU != wantMTU {
			t.Fatalf("results[%d].MTU = %d, want %d", idx, res.MTU, wantMTU)
		}

		if res.Status != runner.StatusPass {
			t.Fatalf("results[%d].Status = %q (%s), want pass", idx, res.Status, res.Reason)
		}

		if res.Throughput == nil || res.Throughput.TotalMbps != 36900.0 {
			t.Fatalf("results[%d].Throughput = %+v, want TotalMbps=36900", idx, res.Throughput)
		}

		if res.CardMetrics != nil {
			t.Fatalf(
				"results[%d].CardMetrics = %+v, want nil for SkipGateway",
				idx,
				res.CardMetrics,
			)
		}

		if len(res.HostCounters) != 2 {
			t.Fatalf("results[%d].HostCounters len = %d, want 2", idx, len(res.HostCounters))
		}

		if res.HostResources == nil || res.HostResources.CPUPercent != 75.0 ||
			res.HostResources.MemUsedMiB != 5120 || res.HostResources.MemTotalMiB != 32768 {
			t.Fatalf(
				"results[%d].HostResources = %+v, want cpu=75.0 mem=5120/32768",
				idx,
				res.HostResources,
			)
		}
	}
}

func TestEvaluateThroughput(t *testing.T) {
	t.Parallel()

	goodTP := &runner.ThroughputReport{
		Protocol:        "tcp",
		DurationSeconds: 10.0,
		UploadMbps:      18000.0,
		DownloadMbps:    18000.0,
		TotalMbps:       36000.0,
	}

	goodOffload := &runner.CardMetricsReport{
		Before: runner.CardMetricsSample{SampleSequence: 1},
		After: runner.CardMetricsSample{
			SampleSequence:           3,
			ChipSharePercent:         96,
			ChipShareMeasured:        true,
			DPFlowsTotal:             4,
			DPFlowsOffloaded:         4,
			DPFlowsOffloadedMeasured: true,
			StuckDropFlows:           0,
			StuckDropFlowsMeasured:   true,
			CardResources: &runner.CardResourceReport{
				CPUAveragePercent:   25.0,
				CPUMaxCorePercent:   40.0,
				TemperatureCelsius:  55.0,
				TemperatureMeasured: true,
				MemUsedMiB:          4096,
				MemTotalMiB:         16384,
			},
		},
	}

	tests := []struct {
		name         string
		testCase     runner.Test
		throughput   *runner.ThroughputReport
		routeRemoved bool
		samples      uint64
		cardMetrics  *runner.CardMetricsReport
		want         runner.Status
	}{
		{
			name:       "skip gateway pass with zero metrics samples",
			testCase:   runner.Test{ID: "bridge-ceiling", SkipGateway: true},
			throughput: goodTP,
			samples:    0,
			want:       runner.StatusPass,
		},
		{
			name:     "zero throughput is not measured",
			testCase: runner.Test{ID: "bridge-ceiling", SkipGateway: true},
			throughput: &runner.ThroughputReport{
				Protocol:        "tcp",
				DurationSeconds: 10,
				TotalMbps:       0,
			},
			samples: 0,
			want:    runner.StatusNotMeasured,
		},
		{
			name:       "gateway test with zero metrics samples is not measured",
			testCase:   runner.Test{ID: "tcp-both-ways", SkipGateway: false},
			throughput: goodTP,
			samples:    0,
			want:       runner.StatusNotMeasured,
		},
		{
			name:         "route removed fails",
			testCase:     runner.Test{ID: "tcp-both-ways", SkipGateway: false},
			throughput:   goodTP,
			routeRemoved: true,
			samples:      2,
			want:         runner.StatusFail,
		},
		{
			name: "gateway throughput with verified offload passes",
			testCase: runner.Test{
				ID:          "tcp-both-ways",
				SkipGateway: false,
				Offload: &runner.OffloadCheck{
					RequireOffloadedFlows: true,
					MinChipSharePercent:   90,
				},
			},
			throughput:  goodTP,
			samples:     2,
			cardMetrics: goodOffload,
			want:        runner.StatusPass,
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.EvaluateThroughput(
					tc.testCase,
					1500,
					tc.throughput,
					tc.routeRemoved,
					tc.samples,
					nil,
					tc.cardMetrics,
				)
				if got.Status != tc.want {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.want)
				}

				if tc.cardMetrics != nil && tc.cardMetrics.After.CardResources != nil {
					if got.CardResources == nil || got.CardResources.MemUsedMiB != 4096 {
						t.Fatalf("CardResources = %+v, want MemUsedMiB=4096", got.CardResources)
					}
				}
			},
		)
	}
}

func TestRunMultiPhaseThroughput(t *testing.T) {
	t.Parallel()

	mockHost := &stubSpeedHost{
		phaseReports: []runner.ThroughputReport{
			{
				Protocol:          "tcp",
				DurationSeconds:   60.0,
				UploadMbps:        21000.0,
				TotalMbps:         21000.0,
				UploadPPS:         1750000.0,
				TotalPPS:          1750000.0,
				UploadRetransmits: 2,
			},
			{
				Protocol:        "tcp",
				DurationSeconds: 60.0,
				DownloadMbps:    22000.0,
				TotalMbps:       22000.0,
				DownloadPPS:     1830000.0,
				TotalPPS:        1830000.0,
			},
		},
	}

	testCase := runner.Test{
		ID:          "ipv4-tcp-unidirectional-speed",
		SkipGateway: true,
		Ports: []runner.HostPort{
			{Namespace: "probe", Link: "nic0"},
			{Namespace: "isp", Link: "nic1"},
		},
		MTUs: []int{1500},
		Throughput: &runner.ThroughputSpec{
			Protocol:        "tcp",
			ParallelStreams: 16,
			Duration:        60 * time.Second,
			ServerNS:        "isp",
			ServerBind:      "198.51.100.2",
			ClientNS:        "probe",
			TargetAddr:      "198.51.100.2",
			Port:            5201,
			UploadLink:      "nic0",
			DownloadLink:    "nic1",
			Phases: []runner.ThroughputPhase{
				{Name: "upload", Bidirectional: false, Reverse: false},
				{Name: "download", Bidirectional: false, Reverse: true},
			},
		},
	}

	results := runner.Run(
		context.Background(),
		testCase,
		runner.RunOptions{},
		mockHost,
		forbiddenGateway{},
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 1 || results[0].Status != runner.StatusPass {
		t.Fatalf("results = %+v, want 1 passing result", results)
	}

	if len(mockHost.throughputCalls) != 2 {
		t.Fatalf("RunThroughput calls = %d, want 2", len(mockHost.throughputCalls))
	}

	if mockHost.throughputCalls[0].Reverse || !mockHost.throughputCalls[1].Reverse {
		t.Fatalf(
			"phase reverse flags = (%t, %t), want (false, true)",
			mockHost.throughputCalls[0].Reverse,
			mockHost.throughputCalls[1].Reverse,
		)
	}

	tp := results[0].Throughput
	if tp == nil || len(tp.Phases) != 2 || tp.UploadMbps != 21000.0 ||
		tp.DownloadMbps != 22000.0 || tp.TotalMbps != 43000.0 || tp.DurationSeconds != 120.0 {
		t.Fatalf("Throughput = %+v, want combined upload/download with 2 phases", tp)
	}
}

func TestRunMultiMTUDistinctPhasePorts(t *testing.T) {
	t.Parallel()

	mockHost := &stubSpeedHost{
		throughput: runner.ThroughputReport{
			Protocol:        "tcp",
			DurationSeconds: 60.0,
			UploadMbps:      18000.0,
			DownloadMbps:    18000.0,
			TotalMbps:       36000.0,
			UploadPPS:       1500000.0,
			DownloadPPS:     1500000.0,
			TotalPPS:        3000000.0,
		},
	}

	testCase := runner.Test{
		ID:          "ipv4-1to1-dnat-speed",
		SkipGateway: true,
		Ports: []runner.HostPort{
			{Namespace: "probe", Link: "nic0"},
			{Namespace: "isp-b", Link: "nic1"},
		},
		MTUs: []int{1500, 1600},
		Throughput: &runner.ThroughputSpec{
			Protocol:        "tcp",
			ParallelStreams: 16,
			Duration:        60 * time.Second,
			ServerNS:        "isp-b",
			ServerBind:      "198.51.100.2",
			ClientNS:        "probe",
			ClientBind:      "10.30.0.10",
			TargetAddr:      "198.51.100.2",
			Port:            5301,
			MTUPortStride:   10,
			UploadLink:      "nic0",
			DownloadLink:    "nic1",
			Phases: []runner.ThroughputPhase{
				{Name: "upload", Bidirectional: false, Reverse: false, Port: 5301},
				{Name: "download", Bidirectional: false, Reverse: true, Port: 5302},
				{Name: "bidirectional", Bidirectional: true, Reverse: false, Port: 5303},
			},
		},
	}

	results := runner.Run(
		context.Background(),
		testCase,
		runner.RunOptions{},
		mockHost,
		forbiddenGateway{},
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 2 || results[0].Status != runner.StatusPass ||
		results[1].Status != runner.StatusPass {
		t.Fatalf("results = %+v, want 2 passing results", results)
	}

	wantPorts := []int{5301, 5302, 5303, 5311, 5312, 5313}
	if len(mockHost.throughputCalls) != len(wantPorts) {
		t.Fatalf("RunThroughput calls = %d, want %d", len(mockHost.throughputCalls), len(wantPorts))
	}

	for idx, wantPort := range wantPorts {
		got := mockHost.throughputCalls[idx]
		if got.Port != wantPort {
			t.Fatalf("call[%d].Port = %d, want %d", idx, got.Port, wantPort)
		}

		if got.ClientBind != "10.30.0.10" {
			t.Fatalf("call[%d].ClientBind = %q, want 10.30.0.10", idx, got.ClientBind)
		}
	}
}

func TestRunVXLANTunnelMTUAdjustment(t *testing.T) {
	t.Parallel()

	mockHost := &stubSpeedHost{
		throughput: runner.ThroughputReport{
			Protocol:        "tcp",
			DurationSeconds: 60.0,
			UploadMbps:      18000.0,
			DownloadMbps:    18000.0,
			TotalMbps:       36000.0,
			UploadPPS:       1500000.0,
			DownloadPPS:     1500000.0,
			TotalPPS:        3000000.0,
		},
	}

	testCase := runner.Test{
		ID:          "single-isp-vxlan-speed",
		SkipGateway: true,
		Ports: []runner.HostPort{
			{Namespace: "probe", Link: "nic0"},
			{Namespace: "isp", Link: "nic1"},
			{
				Namespace:  "isp",
				Link:       "vxlan0",
				ParentLink: "nic1",
				Tunnel: &runner.HostTunnel{
					Type:   "vxlan",
					VNI:    100,
					Local:  netip.MustParseAddr("203.0.113.1"),
					Remote: netip.MustParseAddr("203.0.113.10"),
					Port:   4789,
				},
			},
		},
		MTUs: []int{1500, 1600},
		Throughput: &runner.ThroughputSpec{
			Protocol:        "tcp",
			ParallelStreams: 16,
			Duration:        60 * time.Second,
			ServerNS:        "isp",
			ServerBind:      "198.51.100.2",
			ClientNS:        "probe",
			TargetAddr:      "198.51.100.2",
			Port:            5321,
			MTUPortStride:   10,
			UploadLink:      "nic0",
			DownloadLink:    "nic1",
		},
	}

	results := runner.Run(
		context.Background(),
		testCase,
		runner.RunOptions{},
		mockHost,
		forbiddenGateway{},
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 2 || results[0].Status != runner.StatusPass ||
		results[1].Status != runner.StatusPass {
		t.Fatalf("results = %+v, want 2 passing results", results)
	}

	wantMTUs := []mtuCall{
		{link: "nic0", mtu: 1500},
		{link: "nic1", mtu: 1500},
		{link: "vxlan0", mtu: 1450},
		{link: "nic1", mtu: 1500},
		{link: "nic0", mtu: 1500},
		{link: "vxlan0", mtu: 1450},
		{link: "nic0", mtu: 1600},
		{link: "nic1", mtu: 1600},
		{link: "vxlan0", mtu: 1550},
		{link: "vxlan0", mtu: 1450},
		{link: "nic1", mtu: 1500},
		{link: "nic0", mtu: 1500},
	}
	if len(mockHost.mtuCalls) != len(wantMTUs) {
		t.Fatalf("SetMTU calls = %+v, want %+v", mockHost.mtuCalls, wantMTUs)
	}

	for idx, want := range wantMTUs {
		if mockHost.mtuCalls[idx] != want {
			t.Fatalf("SetMTU[%d] = %+v, want %+v", idx, mockHost.mtuCalls[idx], want)
		}
	}
}

func TestRunMultiPhasePayloadResolutionAcrossMTUs(t *testing.T) {
	t.Parallel()

	mockHost := &stubSpeedHost{
		throughput: runner.ThroughputReport{
			Protocol:        "udp",
			DurationSeconds: 30.0,
			UploadMbps:      5000.0,
			DownloadMbps:    4900.0,
			TotalMbps:       9900.0,
			UploadPPS:       1000000.0,
			DownloadPPS:     980000.0,
			TotalPPS:        1980000.0,
		},
	}

	testCase := runner.Test{
		ID:          "packet-size-mix-speed",
		SkipGateway: true,
		Ports: []runner.HostPort{
			{Namespace: "probe", Link: "nic0"},
			{Namespace: "isp", Link: "nic1"},
		},
		MTUs: []int{1500, 1600},
		Throughput: &runner.ThroughputSpec{
			Protocol:      "udp",
			Bidirectional: true,
			Duration:      30 * time.Second,
			Bitrate:       "0",
			ServerNS:      "isp",
			ServerBind:    "198.51.100.2",
			ClientNS:      "probe",
			TargetAddr:    "198.51.100.2",
			Port:          5341,
			MTUPortStride: 10,
			UploadLink:    "nic0",
			DownloadLink:  "nic1",
			Phases: []runner.ThroughputPhase{
				{Name: "64b", Bidirectional: true, Port: 5341, PayloadBytes: 22},
				{Name: "imix", Bidirectional: true, Port: 5342, PayloadBytes: 576},
				{Name: "full", Bidirectional: true, Port: 5343, PayloadMTUMinus: 28},
			},
		},
	}

	results := runner.Run(
		context.Background(),
		testCase,
		runner.RunOptions{},
		mockHost,
		forbiddenGateway{},
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 2 || results[0].Status != runner.StatusPass ||
		results[1].Status != runner.StatusPass {
		t.Fatalf("results = %+v, want 2 passing results", results)
	}

	wantPayloads := []int{22, 576, 1472, 22, 576, 1572}
	if len(mockHost.throughputCalls) != len(wantPayloads) {
		t.Fatalf(
			"RunThroughput calls = %d, want %d",
			len(mockHost.throughputCalls),
			len(wantPayloads),
		)
	}

	for idx, wantPayload := range wantPayloads {
		got := mockHost.throughputCalls[idx]
		if got.PayloadBytes != wantPayload {
			t.Fatalf("call[%d].PayloadBytes = %d, want %d", idx, got.PayloadBytes, wantPayload)
		}
	}

	if got := results[0].Throughput.Phases[2]; !got.Bidirectional || got.PayloadBytes != 1472 {
		t.Fatalf("MTU 1500 full phase report = %+v, want Bidirectional=true PayloadBytes=1472", got)
	}

	if got := results[1].Throughput.Phases[2]; !got.Bidirectional || got.PayloadBytes != 1572 {
		t.Fatalf("MTU 1600 full phase report = %+v, want Bidirectional=true PayloadBytes=1572", got)
	}
}

func TestRunMultiPhasePerPhaseSpecOverride(t *testing.T) {
	t.Parallel()

	mockHost := &stubSpeedHost{
		throughput: runner.ThroughputReport{
			Protocol:        "tcp",
			DurationSeconds: 10.0,
			UploadMbps:      12000.0,
			DownloadMbps:    11500.0,
			TotalMbps:       23500.0,
			UploadPPS:       1000000.0,
			DownloadPPS:     960000.0,
			TotalPPS:        1960000.0,
		},
	}

	vxlanUDPSpec := &runner.ThroughputSpec{
		Protocol:        "udp",
		ParallelStreams: 0,
		Duration:        10 * time.Second,
		Bitrate:         "0",
		ServerNS:        "isp-b",
		ServerBind:      "198.51.102.2",
		ClientNS:        "probe",
		ClientBind:      "fd00:10:0:1::2",
		TargetAddr:      "64:ff9b::c633:6602",
		UploadLink:      "vxlan0",
		DownloadLink:    "nic1.102",
	}

	testCase := runner.Test{
		ID:          "mixed-nat64-override",
		SkipGateway: true,
		Ports: []runner.HostPort{
			{Namespace: "probe", Link: "nic0"},
			{Namespace: "isp-a", Link: "nic1.101"},
		},
		MTUs: []int{1500, 1600},
		Throughput: &runner.ThroughputSpec{
			Protocol:        "tcp",
			ParallelStreams: 16,
			Duration:        10 * time.Second,
			ServerNS:        "isp-a",
			ServerBind:      "198.51.100.2",
			ClientNS:        "probe",
			ClientBind:      "fd00:10::2",
			TargetAddr:      "64:ff9b::c633:6402",
			Port:            5401,
			MTUPortStride:   20,
			UploadLink:      "nic0",
			DownloadLink:    "nic1.101",
			Phases: []runner.ThroughputPhase{
				{Name: "tcp-upload", Bidirectional: false, Reverse: false, Port: 5401},
				{
					Name:            "vxlan-udp-bidirectional",
					Bidirectional:   true,
					Reverse:         false,
					Port:            5412,
					PayloadMTUMinus: 100,
					Spec:            vxlanUDPSpec,
				},
			},
		},
	}

	results := runner.Run(
		context.Background(),
		testCase,
		runner.RunOptions{},
		mockHost,
		forbiddenGateway{},
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 2 || results[0].Status != runner.StatusPass ||
		results[1].Status != runner.StatusPass {
		t.Fatalf("results = %+v, want 2 passing results", results)
	}

	if len(mockHost.throughputCalls) != 4 {
		t.Fatalf("RunThroughput calls = %d, want 4", len(mockHost.throughputCalls))
	}

	mtu1500UDP := mockHost.throughputCalls[1]
	if mtu1500UDP.Protocol != "udp" || mtu1500UDP.ServerNS != "isp-b" ||
		mtu1500UDP.UploadLink != "vxlan0" || mtu1500UDP.DownloadLink != "nic1.102" ||
		mtu1500UDP.Port != 5412 || mtu1500UDP.PayloadBytes != 1400 || !mtu1500UDP.Bidirectional {
		t.Fatalf("MTU 1500 override spec = %+v", mtu1500UDP)
	}

	mtu1600UDP := mockHost.throughputCalls[3]
	if mtu1600UDP.Port != 5432 || mtu1600UDP.PayloadBytes != 1500 ||
		mtu1600UDP.TargetAddr != "64:ff9b::c633:6602" {
		t.Fatalf("MTU 1600 override spec = %+v", mtu1600UDP)
	}
}
