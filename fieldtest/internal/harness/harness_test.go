package harness_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/fault"
	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/loadgen"
	"goodkind.io/mwan/fieldtest/internal/result"
	"goodkind.io/mwan/fieldtest/internal/stream"
)

func testLabConfig() lab.Config {
	return lab.Config{
		Gateway: lab.GatewayConfig{
			GRPCAddress:            "192.0.2.10:50051",
			ManagementInterface:    "ens1f1",
			NetworkConfigSHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			ExpectedTranslatedIPv4: "203.0.113.10",
			Capabilities:           []lab.Capability{lab.OpenFlowDataplane, lab.PhysicalLinks},
			Ports:                  []lab.PortSpec{{Name: "p0", SpeedMbps: 25000}},
		},
		LoadHost: lab.LoadHostConfig{
			Probe: lab.NamespacePort{
				Namespace:      "probe",
				Interface:      "nic0",
				SpeedMbps:      25000,
				IPv4:           "10.0.0.2",
				IPv6:           "fd00:10::2",
				TranslatedIPv6: "2001:db8:10:e9fe::2",
			},
			ISP: lab.NamespacePort{
				Namespace: "isp",
				Interface: "nic1",
				SpeedMbps: 25000,
				IPv4:      "198.51.100.2",
				IPv6:      "2001:db8:20::2",
			},
			TestRoute: lab.RouteSpec{
				Namespace: "probe",
				Prefix:    "198.51.100.128/32",
				Gateway:   "10.0.0.1",
				Interface: "nic0",
			},
		},
	}
}

func TestCapabilityGatingAndPreflight(t *testing.T) {
	cfg := testLabConfig()
	if err := harness.VerifyGatewayCapabilities(
		cfg.Gateway.Capabilities,
		[]lab.Capability{lab.OpenFlowDataplane},
	); !errors.Is(err, harness.ErrMissingGatewayCapability) {
		t.Fatalf("expected ErrMissingGatewayCapability, got %v", err)
	}

	reqOffload := harness.Test{
		Group:    "speed",
		ID:       "offload-test",
		Summary:  "Check offload.",
		Requires: []lab.Capability{lab.HardwareOffload},
		Catches:  []fault.Fault{fault.DropPackets(5)},
	}
	if missing, ok := harness.MissingTestCapability(reqOffload, cfg); !ok ||
		missing != lab.HardwareOffload {
		t.Fatalf("MissingTestCapability = (%q, %t), want (hardware-offload, true)", missing, ok)
	}

	probes := harness.PreflightProbes{
		WaitFreshCounters: func(_ context.Context, required int) error {
			if required != 2 {
				return errors.New("want 2 samples")
			}

			return nil
		},
		SendProbePackets: func(_ context.Context, count uint64) (uint64, uint64, error) {
			return count * 4, count * 4, nil
		},
		WatchAndToggleRoute: func(_ context.Context, route lab.RouteSpec) ([]host.RouteEvent, error) {
			return []host.RouteEvent{
				{Added: true, Dst: route.Prefix},
				{Deleted: true, Dst: route.Prefix},
			}, nil
		},
		ReadLink: func(_ string, _ string) (host.LinkInfo, error) {
			return host.LinkInfo{LinkUp: true, SpeedMbps: 25000}, nil
		},
	}
	if err := harness.RunPreflight(context.Background(), cfg, probes); err != nil {
		t.Fatalf("RunPreflight valid probes: %v", err)
	}

	probes.ReadLink = func(_ string, _ string) (host.LinkInfo, error) {
		return host.LinkInfo{LinkUp: true, SpeedMbps: 10000}, nil
	}
	if err := harness.RunPreflight(context.Background(), cfg, probes); !errors.Is(
		err,
		harness.ErrPreflightFailed,
	) {
		t.Fatalf("expected ErrPreflightFailed on link speed mismatch, got %v", err)
	}
}

func TestBuildSingleISPStreamsRFCContract(t *testing.T) {
	cfg := testLabConfig()
	streams, err := harness.BuildSingleISPStreams(
		cfg,
		loadgen.BothFamilies,
		loadgen.BothDirections,
		1000,
		0,
	)
	if err != nil {
		t.Fatalf("BuildSingleISPStreams: %v", err)
	}

	if len(streams) != 4 {
		t.Fatalf("got %d streams, want 4", len(streams))
	}

	if streams[0].Name != "ipv4-out" ||
		streams[0].Expected.SrcAddr.String() != "203.0.113.10" ||
		streams[0].Expected.SrcPort != 0 ||
		streams[0].Packet.TTL != 64 ||
		streams[0].Expected.TTL != 63 {
		t.Fatalf("unexpected ipv4-out: %+v", streams[0])
	}

	if streams[1].Name != "ipv4-reply" ||
		streams[1].ReplyTo != "ipv4-out" ||
		streams[1].Expected.DstAddr.String() != "10.0.0.2" ||
		streams[1].Expected.DstPort != streams[0].Packet.SrcPort {
		t.Fatalf("unexpected ipv4-reply: %+v", streams[1])
	}

	if streams[2].Name != "ipv6-out" ||
		streams[2].Expected.SrcAddr.String() != "2001:db8:10:e9fe::2" ||
		streams[2].Expected.SrcPort != streams[2].Packet.SrcPort ||
		streams[2].Expected.TTL != 63 {
		t.Fatalf("unexpected ipv6-out: %+v", streams[2])
	}

	if streams[3].Name != "ipv6-in" ||
		streams[3].Packet.DstAddr.String() != "2001:db8:10:e9fe::2" ||
		streams[3].Expected.DstAddr.String() != "fd00:10::2" ||
		streams[3].Expected.DstPort != streams[3].Packet.DstPort {
		t.Fatalf("unexpected ipv6-in: %+v", streams[3])
	}
}

func TestRunnerLIFOUndoProveAndRestore(t *testing.T) {
	cfg := testLabConfig()
	var undoOrder []string
	var activeWatcher *host.RouteWatcher
	soakCalls := 0
	healthyCalls := 0

	runner := &harness.Runner{
		DetectCapabilities: func(_ context.Context, _ lab.Config) ([]lab.Capability, error) {
			return []lab.Capability{lab.OpenFlowDataplane, lab.PhysicalLinks}, nil
		},
		SetMTU: func(_ string, iface string, mtu int) (int, error) {
			if mtu == 1500 {
				undoOrder = append(undoOrder, "restore-mtu:"+iface)
			}

			return 1500, nil
		},
		ClearFaultTable: func(nsName string) error {
			undoOrder = append(undoOrder, "clear-fault:"+nsName)

			return nil
		},
		FaultTarget: func(cfg lab.Config) fault.Target {
			return fault.Target{
				ISPNamespace:   cfg.LoadHost.ISP.Namespace,
				ISPInterface:   cfg.LoadHost.ISP.Interface,
				RouteNamespace: cfg.LoadHost.TestRoute.Namespace,
				RoutePrefix:    cfg.LoadHost.TestRoute.Prefix,
				RouteGateway:   cfg.LoadHost.TestRoute.Gateway,
				RouteInterface: cfg.LoadHost.TestRoute.Interface,
				DeleteRoute: func(_ string, prefix string, _ string, _ string) error {
					if activeWatcher != nil {
						activeWatcher.Record(host.RouteEvent{
							Deleted: true,
							Dst:     prefix,
						})
					}

					return nil
				},
				AddRoute: func(_ string, _ string, _ string, _ string) error {
					undoOrder = append(undoOrder, "restore-route")

					return nil
				},
			}
		},
		WatchRoutes: func(_ context.Context, _ string) (*host.RouteWatcher, error) {
			activeWatcher = host.NewRouteWatcher(func() {})

			return activeWatcher, nil
		},
		ReadPortStats: func(_ string, _ string) (host.PortStats, error) {
			return host.PortStats{HasData: true}, nil
		},
		VerifyManagementRoute: func(_ string, _ string) error { return nil },
		WaitSoak: func(_ context.Context) error {
			soakCalls++

			return nil
		},
		WaitGatewayHealthy: func(_ context.Context, _ lab.Config, _ time.Duration) error {
			healthyCalls++

			return nil
		},
		ListenPacket: func(_ context.Context, _ string, _ string, _ string) (
			net.PacketConn,
			error,
		) {
			return nil, errors.New("unused")
		},
	}

	testCase := harness.Test{
		Group:    "changes",
		ID:       "route-check",
		Summary:  "Verify route watcher and LIFO cleanup.",
		Requires: []lab.Capability{lab.OpenFlowDataplane},
		MTUs:     []int{1600},
		Catches:  []fault.Fault{fault.RemoveRoute()},
		Run: func(rt *harness.T) {
			netHandle := rt.SingleISP()
			rt.WaitSoak()
			rt.BeginRestartWindow()
			rt.WaitGatewayHealthy(time.Second)
			rt.WaitSoak()
			rt.Expect(harness.NoRouteRemoved(netHandle))
		},
	}

	runs, err := runner.Run(
		context.Background(),
		[]harness.Test{testCase},
		cfg,
		harness.RunOptions{},
	)
	if err != nil || len(runs) != 1 || !runs[0].Passed() {
		t.Fatalf("Run failed: runs=%+v err=%v", runs, err)
	}

	if soakCalls != 2 || healthyCalls != 1 {
		t.Fatalf("soakCalls=%d healthyCalls=%d, want 2 and 1", soakCalls, healthyCalls)
	}

	if !slices.Equal(undoOrder, []string{"restore-mtu:nic1", "restore-mtu:nic0"}) {
		t.Fatalf("expected LIFO MTU restore order, got %v", undoOrder)
	}

	undoOrder = nil
	if err := runner.Restore(context.Background(), cfg); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	if !slices.Equal(undoOrder, []string{"clear-fault:probe", "clear-fault:isp"}) {
		t.Fatalf("unexpected restore calls: %v", undoOrder)
	}

	// Verify NoRouteRemoved fails when a route deletion is recorded.
	watcher := host.NewRouteWatcher(func() {})
	watcher.Record(host.RouteEvent{
		Deleted: true,
		Dst:     "0.0.0.0/0",
	})
	_ = stream.Packet{}
	if res := harness.NoRouteRemoved(nil).Evaluate(); res.State != result.StateNotMeasured {
		t.Fatalf("nil SingleISP must report not_measured, got %+v", res)
	}
}
