package runner_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestEvaluate(t *testing.T) {
	t.Parallel()

	good := runner.StreamReport{Name: "ipv4-out", Sent: 100, Received: 100}
	with := func(change func(*runner.StreamReport)) []runner.StreamReport {
		bad := good
		change(&bad)

		// Place the passing stream first to verify that
		// Evaluate checks every stream in the slice.
		return []runner.StreamReport{good, bad}
	}

	tests := []struct {
		name         string
		reports      []runner.StreamReport
		routeRemoved bool
		samples      uint64
		want         runner.Status
	}{
		{"all arrived", []runner.StreamReport{good}, false, 2, runner.StatusPass},
		{
			"lost packets",
			with(func(r *runner.StreamReport) {
				r.Received = 95
				r.Lost = 5
			}),
			false,
			2,
			runner.StatusFail,
		},
		{
			"send errors",
			with(func(r *runner.StreamReport) { r.SendErrors = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong source",
			with(func(r *runner.StreamReport) { r.WrongSrc = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong destination",
			with(func(r *runner.StreamReport) { r.WrongDst = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong ttl",
			with(func(r *runner.StreamReport) { r.WrongTTL = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"nat port changed",
			with(func(r *runner.StreamReport) { r.PortChanged = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{"route removed", []runner.StreamReport{good}, true, 2, runner.StatusFail},
		{"no streams", nil, false, 2, runner.StatusNotMeasured},
		{
			"one stream sent nothing",
			with(func(r *runner.StreamReport) {
				r.Sent = 0
				r.Received = 0
			}),
			false,
			2,
			runner.StatusNotMeasured,
		},
		{"no card metrics", []runner.StreamReport{good}, false, 0, runner.StatusNotMeasured},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{ID: "bf2-example"},
					1500,
					tc.reports,
					tc.routeRemoved,
					0,
					tc.samples,
					nil,
					nil,
				)
				if got.Status != tc.want {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.want)
				}
			},
		)
	}
}

func TestDSCPToTrafficClass(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		dscp    uint8
		want    int
		wantErr bool
	}{
		{name: "zero", dscp: 0, want: 0, wantErr: false},
		{name: "af11", dscp: 10, want: 40, wantErr: false},
		{name: "ef", dscp: 46, want: 184, wantErr: false},
		{name: "max", dscp: 63, want: 252, wantErr: false},
		{name: "out of range", dscp: 64, want: 0, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got, err := runner.DSCPToTrafficClass(tc.dscp)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("DSCPToTrafficClass(%d) = %d, want error", tc.dscp, got)
					}

					return
				}

				if err != nil {
					t.Fatalf("DSCPToTrafficClass(%d) unexpected error: %v", tc.dscp, err)
				}

				if got != tc.want {
					t.Fatalf("DSCPToTrafficClass(%d) = %d, want %d", tc.dscp, got, tc.want)
				}
			},
		)
	}
}

func TestValidateHostPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		port    runner.HostPort
		wantErr bool
	}{
		{
			name:    "physical port",
			port:    runner.HostPort{Namespace: "probe", Link: "nic0"},
			wantErr: false,
		},
		{
			name: "valid VLAN port",
			port: runner.HostPort{
				Namespace:  "probe",
				Link:       "nic0.100",
				ParentLink: "nic0",
				VLANID:     100,
			},
			wantErr: false,
		},
		{
			name:    "VLAN without parent",
			port:    runner.HostPort{Namespace: "probe", Link: "nic0.100", VLANID: 100},
			wantErr: true,
		},
		{
			name:    "parent without VLAN ID",
			port:    runner.HostPort{Namespace: "probe", Link: "nic0.100", ParentLink: "nic0"},
			wantErr: true,
		},
		{
			name: "VLAN ID above 4094",
			port: runner.HostPort{
				Namespace:  "probe",
				Link:       "nic0.4095",
				ParentLink: "nic0",
				VLANID:     4095,
			},
			wantErr: true,
		},
		{
			name: "physical port with valid neighbors",
			port: runner.HostPort{
				Namespace: "probe",
				Link:      "nic0",
				Neighbors: []runner.HostNeighbor{
					{IP: netip.MustParseAddr("10.100.0.1"), MAC: "00:00:5e:00:53:04"},
					{IP: netip.MustParseAddr("fd00:100::1"), MAC: "00:00:5e:00:53:04"},
				},
			},
			wantErr: false,
		},
		{
			name: "neighbor with invalid IP",
			port: runner.HostPort{
				Namespace: "probe",
				Link:      "nic0",
				Neighbors: []runner.HostNeighbor{
					{IP: netip.Addr{}, MAC: "00:00:5e:00:53:04"},
				},
			},
			wantErr: true,
		},
		{
			name: "neighbor with invalid MAC",
			port: runner.HostPort{
				Namespace:  "probe-vlan100",
				Link:       "nic0.100",
				ParentLink: "nic0",
				VLANID:     100,
				Neighbors: []runner.HostNeighbor{
					{IP: netip.MustParseAddr("10.100.0.1"), MAC: "not-a-mac"},
				},
			},
			wantErr: true,
		},
		{
			name: "neighbor with empty MAC",
			port: runner.HostPort{
				Namespace: "probe",
				Link:      "nic0",
				Neighbors: []runner.HostNeighbor{
					{IP: netip.MustParseAddr("10.100.0.1"), MAC: ""},
				},
			},
			wantErr: true,
		},
		{
			name: "valid VXLAN tunnel port",
			port: runner.HostPort{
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
			wantErr: false,
		},
		{
			name: "tunnel and VLAN conflict",
			port: runner.HostPort{
				Namespace:  "isp",
				Link:       "vxlan0",
				ParentLink: "nic1",
				VLANID:     101,
				Tunnel: &runner.HostTunnel{
					Type:   "vxlan",
					VNI:    100,
					Local:  netip.MustParseAddr("203.0.113.1"),
					Remote: netip.MustParseAddr("203.0.113.10"),
					Port:   4789,
				},
			},
			wantErr: true,
		},
		{
			name: "tunnel with unsupported type",
			port: runner.HostPort{
				Namespace: "isp",
				Link:      "gre0",
				Tunnel: &runner.HostTunnel{
					Type:   "gre",
					VNI:    100,
					Local:  netip.MustParseAddr("203.0.113.1"),
					Remote: netip.MustParseAddr("203.0.113.10"),
					Port:   4789,
				},
			},
			wantErr: true,
		},
		{
			name: "tunnel with zero VNI",
			port: runner.HostPort{
				Namespace: "isp",
				Link:      "vxlan0",
				Tunnel: &runner.HostTunnel{
					Type:   "vxlan",
					VNI:    0,
					Local:  netip.MustParseAddr("203.0.113.1"),
					Remote: netip.MustParseAddr("203.0.113.10"),
					Port:   4789,
				},
			},
			wantErr: true,
		},
		{
			name: "tunnel with invalid remote IP",
			port: runner.HostPort{
				Namespace: "isp",
				Link:      "vxlan0",
				Tunnel: &runner.HostTunnel{
					Type:   "vxlan",
					VNI:    100,
					Local:  netip.MustParseAddr("203.0.113.1"),
					Remote: netip.Addr{},
					Port:   4789,
				},
			},
			wantErr: true,
		},
		{
			name: "tunnel with invalid port",
			port: runner.HostPort{
				Namespace: "isp",
				Link:      "vxlan0",
				Tunnel: &runner.HostTunnel{
					Type:   "vxlan",
					VNI:    100,
					Local:  netip.MustParseAddr("203.0.113.1"),
					Remote: netip.MustParseAddr("203.0.113.10"),
					Port:   0,
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := runner.ValidateHostPort(tc.port)
				if tc.wantErr && err == nil {
					t.Fatalf("ValidateHostPort(%+v) = nil, want error", tc.port)
				}

				if !tc.wantErr && err != nil {
					t.Fatalf("ValidateHostPort(%+v) unexpected error: %v", tc.port, err)
				}
			},
		)
	}
}

func TestEvaluateExpectRouteRemovalWithin(t *testing.T) {
	t.Parallel()

	streams := []runner.StreamReport{{Name: "ipv4-out", Sent: 100, Received: 100}}
	limit := 2 * time.Second

	tests := []struct {
		name              string
		routeRemoved      bool
		routeRemovedAfter time.Duration
		wantStatus        runner.Status
		wantReasonPart    string
	}{
		{
			name:              "removed within limit passes",
			routeRemoved:      true,
			routeRemovedAfter: 500 * time.Millisecond,
			wantStatus:        runner.StatusPass,
		},
		{
			name:              "removed at exact limit passes",
			routeRemoved:      true,
			routeRemovedAfter: limit,
			wantStatus:        runner.StatusPass,
		},
		{
			name:              "not removed fails",
			routeRemoved:      false,
			routeRemovedAfter: 0,
			wantStatus:        runner.StatusFail,
			wantReasonPart:    "was not removed within 2s",
		},
		{
			name:              "removed after limit fails",
			routeRemoved:      true,
			routeRemovedAfter: 3 * time.Second,
			wantStatus:        runner.StatusFail,
			wantReasonPart:    "exceeds limit 2s",
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{
						ID:                       "bfd-freeze",
						ExpectRouteRemovalWithin: limit,
					},
					1500,
					streams,
					tc.routeRemoved,
					tc.routeRemovedAfter,
					2,
					nil,
					nil,
				)
				if got.Status != tc.wantStatus {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.wantStatus)
				}

				if got.RouteRemoved != tc.routeRemoved {
					t.Fatalf("RouteRemoved = %t, want %t", got.RouteRemoved, tc.routeRemoved)
				}

				if got.RouteRemovedAfter != tc.routeRemovedAfter {
					t.Fatalf(
						"RouteRemovedAfter = %s, want %s",
						got.RouteRemovedAfter,
						tc.routeRemovedAfter,
					)
				}

				if tc.wantReasonPart != "" && !strings.Contains(got.Reason, tc.wantReasonPart) {
					t.Fatalf("Reason = %q, want substring %q", got.Reason, tc.wantReasonPart)
				}
			},
		)
	}
}

type actionTestHost struct {
	routeEvents      chan runner.RouteEvent
	dhcpStarted      atomic.Int32
	dhcpStopped      atomic.Int32
	dhcpLastDelay    atomic.Int64
	dhcpv6Started    atomic.Int32
	dhcpv6Stopped    atomic.Int32
	multiTupleCalls  atomic.Int32
	runStreamsCalled atomic.Int32
	watchRouteCalled atomic.Int32
	orderLog         *[]string
	watchOrderLog    *[]string
	onRunStreams     func()
	dhcpServerSpecs  []runner.DHCPv4ServerSpec
	dhcpv6Specs      []runner.DHCPv6ServerSpec
}

func (h *actionTestHost) VerifyMgmtRoute(string, []string) error { return nil }

func (h *actionTestHost) SetupNetwork(context.Context, []runner.HostPort) (runner.Undo, error) {
	return func(context.Context) error { return nil }, nil
}

func (h *actionTestHost) StartBIRD(context.Context, string, []byte) (runner.Undo, error) {
	return func(context.Context) error { return nil }, nil
}

func (h *actionTestHost) ReconfigureBIRD(context.Context, string, []byte) error {
	return nil
}

func (h *actionTestHost) StartDHCPv4Server(
	_ context.Context,
	spec runner.DHCPv4ServerSpec,
) (runner.Undo, error) {
	h.dhcpStarted.Add(1)
	h.dhcpServerSpecs = append(h.dhcpServerSpecs, spec)
	if h.orderLog != nil {
		*h.orderLog = append(*h.orderLog, "start-dhcpv4")
	}

	return func(context.Context) error {
		h.dhcpStopped.Add(1)
		if h.orderLog != nil {
			*h.orderLog = append(*h.orderLog, "stop-dhcpv4")
		}

		return nil
	}, nil
}

func (h *actionTestHost) SetDHCPv4Delay(delay time.Duration) {
	h.dhcpLastDelay.Store(delay.Nanoseconds())
}

func (h *actionTestHost) SetDHCPv4ClientIP(netip.Addr) {}

func (h *actionTestHost) WaitDHCPv4ClientIP(context.Context, netip.Addr) error { return nil }

func (h *actionTestHost) WaitDHCPv4Renewal(context.Context, netip.Addr) error { return nil }

func (h *actionTestHost) StartDHCPv6Server(
	_ context.Context,
	spec runner.DHCPv6ServerSpec,
) (runner.Undo, error) {
	h.dhcpv6Started.Add(1)
	h.dhcpv6Specs = append(h.dhcpv6Specs, spec)
	if h.orderLog != nil {
		*h.orderLog = append(*h.orderLog, "start-dhcpv6")
	}

	return func(context.Context) error {
		h.dhcpv6Stopped.Add(1)
		if h.orderLog != nil {
			*h.orderLog = append(*h.orderLog, "stop-dhcpv6")
		}

		return nil
	}, nil
}

func (h *actionTestHost) SetDHCPv6Prefix(netip.Prefix) {}

func (h *actionTestHost) WaitDHCPv6Prefix(context.Context, netip.Prefix) error { return nil }

func (h *actionTestHost) WaitRoute(_ context.Context, _ string, prefix netip.Prefix) error {
	if h.watchOrderLog != nil {
		*h.watchOrderLog = append(*h.watchOrderLog, "wait-route:"+prefix.String())
	}

	return nil
}

func (h *actionTestHost) LinkSpeedMbps(string, string) (uint32, error) { return 25000, nil }

func (h *actionTestHost) SetMTU(string, string, int) (int, error) { return 1500, nil }

func (h *actionTestHost) SetLinkMAC(context.Context, string, string, string) error { return nil }

func (h *actionTestHost) SetLoopbackAddr(context.Context, string, netip.Prefix, bool) error {
	return nil
}

func (h *actionTestHost) LinkCounters(string, string) (runner.LinkStats, error) {
	return runner.LinkStats{}, nil
}

func (h *actionTestHost) ResourceSnapshot() (runner.HostResourceSnapshot, error) {
	return runner.HostResourceSnapshot{
		TotalTicks:    100,
		IdleTicks:     50,
		MemTotalBytes: 1024 * 1024 * 1024,
		MemUsedBytes:  256 * 1024 * 1024,
	}, nil
}

func (h *actionTestHost) WatchRoute(
	ctx context.Context,
	_ string,
	_ netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	h.watchRouteCalled.Add(1)
	if h.watchOrderLog != nil {
		*h.watchOrderLog = append(*h.watchOrderLog, "watch-route")
	}

	go func() {
		<-ctx.Done()
		close(h.routeEvents)
	}()

	return h.routeEvents, nil
}

func (h *actionTestHost) RunStreams(
	_ context.Context,
	streams []runner.Stream,
	_ int,
	ready chan<- struct{},
	stop <-chan struct{},
) ([]runner.StreamReport, error) {
	h.runStreamsCalled.Add(1)
	if h.watchOrderLog != nil {
		*h.watchOrderLog = append(*h.watchOrderLog, "run-streams")
	}

	if h.onRunStreams != nil {
		h.onRunStreams()
	}

	close(ready)
	<-stop

	reports := make([]runner.StreamReport, 0, len(streams))
	for _, stream := range streams {
		reports = append(
			reports,
			runner.StreamReport{
				Name:     stream.Name,
				Sent:     100,
				Received: 100,
			},
		)
	}

	return reports, nil
}

func (h *actionTestHost) RunThroughput(
	context.Context,
	runner.ThroughputSpec,
	int,
) (runner.ThroughputReport, error) {
	return runner.ThroughputReport{}, nil
}

func (h *actionTestHost) SendAndVerifyICMPv6Error(
	context.Context,
	runner.ICMPv6ErrorSpec,
) error {
	return nil
}

func (h *actionTestHost) SendICMPv6ErrorFlood(
	context.Context,
	runner.ICMPv6ErrorSpec,
	int,
	time.Duration,
) error {
	return nil
}

func (h *actionTestHost) SendAndVerifyFragmentedUDP(
	context.Context,
	runner.FragmentedUDPSpec,
) error {
	return nil
}

func (h *actionTestHost) SendMultiTupleUDP(
	context.Context,
	runner.MultiTupleUDPSpec,
) error {
	h.multiTupleCalls.Add(1)

	return nil
}

func (h *actionTestHost) RunUDPEchoBurst(
	context.Context,
	runner.UDPEchoBurstSpec,
) (runner.UDPEchoBurstReport, error) {
	return runner.UDPEchoBurstReport{}, nil
}

func (h *actionTestHost) RunWeightedLB(
	context.Context,
	runner.WeightedLBSpec,
) (runner.WeightedLBReport, error) {
	return runner.WeightedLBReport{}, nil
}

func (h *actionTestHost) RunTCPChurn(
	context.Context,
	runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	return runner.TCPChurnReport{}, nil
}

func (h *actionTestHost) RunColdTCP(
	context.Context,
	runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	return runner.ColdTCPReport{}, nil
}

func (h *actionTestHost) OpenActiveTCP(
	context.Context,
	runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	return nil, nil
}

type actionTestGateway struct {
	networkHash  string
	seq          atomic.Uint64
	stopped      atomic.Int32
	frozen       atomic.Int32
	thawed       atomic.Int32
	bgpStatusVal runner.BGPStatus
	activeAlerts []string
	orderLog     *[]string
}

func (g *actionTestGateway) InstallConfig(
	context.Context,
	runner.GatewayConfig,
) (runner.Undo, error) {
	if g.orderLog != nil {
		*g.orderLog = append(*g.orderLog, "install-config")
	}

	return func(context.Context) error {
		if g.orderLog != nil {
			*g.orderLog = append(*g.orderLog, "undo-config")
		}

		return nil
	}, nil
}

func (g *actionTestGateway) LoadedNetworkHash(context.Context) (string, error) {
	return g.networkHash, nil
}

func (g *actionTestGateway) WaitHealthy(context.Context) error { return nil }

func (g *actionTestGateway) CardMetrics(context.Context) (runner.CardMetricsSample, error) {
	seq := g.seq.Add(1)

	return runner.CardMetricsSample{
		SampleSequence:        seq,
		Table0RefreshCount:    seq * 2,
		Table0RefreshMeasured: true,
		ActiveAlerts:          g.activeAlerts,
	}, nil
}

func (g *actionTestGateway) RestartDaemon(context.Context) error { return nil }

func (g *actionTestGateway) StopDaemon(context.Context) error {
	g.stopped.Add(1)

	return nil
}

func (g *actionTestGateway) KillDaemon(context.Context) error { return nil }

func (g *actionTestGateway) FreezeDaemon(context.Context) error {
	g.frozen.Add(1)

	return nil
}

func (g *actionTestGateway) ThawDaemon(context.Context) error {
	g.thawed.Add(1)

	return nil
}

func (g *actionTestGateway) RestartOVS(context.Context) error { return nil }

func (g *actionTestGateway) CheckNetwork(context.Context, []byte) (string, error) {
	return "", nil
}

func (g *actionTestGateway) ReloadDaemon(context.Context, *runner.GatewayConfig) error {
	return nil
}

func (g *actionTestGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	return g.bgpStatusVal, nil
}

func (g *actionTestGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	return nil, nil
}

func (g *actionTestGateway) DumpFlows(context.Context, string) (string, error) {
	return "", nil
}

func (g *actionTestGateway) DumpGroups(context.Context, string) (string, error) {
	return "", nil
}

func (g *actionTestGateway) DumpConntrack(context.Context) (string, error) {
	return "", nil
}

func (g *actionTestGateway) PortPhyCounters(
	context.Context,
	[]string,
) (map[string]runner.PortPhyCounters, error) {
	return map[string]runner.PortPhyCounters{}, nil
}

func (g *actionTestGateway) SwapDaemonBinary(context.Context) error { return nil }

func (g *actionTestGateway) RollbackDaemonBinary(context.Context) error { return nil }

func (g *actionTestGateway) CleanupDaemonBinary(context.Context) error { return nil }

func (g *actionTestGateway) RebootCard(context.Context) error { return nil }

func (g *actionTestGateway) BootID(context.Context) (string, error) { return "boot-1", nil }

func (g *actionTestGateway) CheckSystemdOrderingCycles(context.Context) error { return nil }

func (g *actionTestGateway) GetOVSOtherConfig(context.Context, string) (string, error) {
	return "", nil
}

func (g *actionTestGateway) GetOVSInterfaceOption(
	context.Context,
	string,
	string,
) (string, error) {
	return "", nil
}

func (g *actionTestGateway) SetPMDCores(context.Context, string, int) error           { return nil }
func (g *actionTestGateway) SetOVSOtherConfig(context.Context, string, string) error  { return nil }
func (g *actionTestGateway) RestoreOVSGroups(context.Context, string, []string) error { return nil }
func (g *actionTestGateway) RestoreOVSFlows(context.Context, string, []string) error  { return nil }

func (g *actionTestGateway) ReadOVSLogTail(
	context.Context,
	int,
) (string, error) {
	return "", nil
}

func (g *actionTestGateway) FlushDatapathFlows(context.Context) error {
	return nil
}

func (g *actionTestGateway) DumpDatapathFlows(context.Context) (string, error) {
	return "", nil
}

func (g *actionTestGateway) SetOVSPortState(context.Context, string, string, bool) error {
	return nil
}

func TestRunActionReceivesHostAndRecordsRouteRemovalTiming(t *testing.T) {
	t.Parallel()

	netJSON := []byte(`{"test":true}`)
	sum := sha256.Sum256(netJSON)

	mockHost := &actionTestHost{
		routeEvents: make(chan runner.RouteEvent, 1),
	}
	mockGW := &actionTestGateway{
		networkHash: hex.EncodeToString(sum[:]),
		bgpStatusVal: runner.BGPStatus{
			Announcing:     true,
			AllEstablished: true,
			Peers: []runner.BGPPeerStatus{
				{Address: "10.0.0.1", AFI: "ipv4", SessionState: "ESTABLISHED", Established: true},
			},
		},
	}

	var gotHost runner.Host
	var gotBGP runner.BGPStatus

	testCase := runner.Test{
		ID: "m31-action-primitive",
		Gateway: runner.GatewayConfig{
			NetworkJSON: netJSON,
		},
		Ports:                    []runner.HostPort{{Namespace: "probe", Link: "nic0"}},
		WatchNS:                  "probe",
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 5 * time.Second,
		MTUs:                     []int{1500},
		Streams:                  []runner.Stream{{Name: "ipv4-out"}},
		Action: func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
			gotHost = host
			status, err := gw.BGPStatus(ctx)
			if err != nil {
				return err
			}

			gotBGP = status

			if err := gw.FreezeDaemon(ctx); err != nil {
				return err
			}

			mockHost.routeEvents <- runner.RouteEvent{Removed: true}

			if err := gw.ThawDaemon(ctx); err != nil {
				return err
			}

			return gw.StopDaemon(ctx)
		},
	}

	results := runner.Run(
		t.Context(),
		testCase,
		runner.RunOptions{Settle: time.Millisecond},
		mockHost,
		mockGW,
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}

	res := results[0]
	if res.Status != runner.StatusPass {
		t.Fatalf("status = %q (%s), want pass", res.Status, res.Reason)
	}

	if gotHost != mockHost {
		t.Fatal("Action did not receive the expected Host instance")
	}

	if !gotBGP.Announcing || !gotBGP.AllEstablished || len(gotBGP.Peers) != 1 {
		t.Fatalf("BGPStatus = %+v, want announcing and 1 established peer", gotBGP)
	}

	if mockGW.frozen.Load() != 1 || mockGW.thawed.Load() != 1 || mockGW.stopped.Load() != 1 {
		t.Fatalf(
			"daemon control calls = (freeze=%d thaw=%d stop=%d), want (1, 1, 1)",
			mockGW.frozen.Load(),
			mockGW.thawed.Load(),
			mockGW.stopped.Load(),
		)
	}

	if !res.RouteRemoved {
		t.Fatal("RouteRemoved = false, want true")
	}

	if res.RouteRemovedAfter > testCase.ExpectRouteRemovalWithin {
		t.Fatalf(
			"RouteRemovedAfter = %s, exceeds %s",
			res.RouteRemovedAfter,
			testCase.ExpectRouteRemovalWithin,
		)
	}

	if res.CardMetrics == nil || res.CardMetrics.Table0RefreshDelta == 0 {
		t.Fatalf("CardMetrics.Table0RefreshDelta = %+v, want > 0", res.CardMetrics)
	}
}

func TestRunStartsAndUndoesDHCPv4ServerBeforeInstallConfig(t *testing.T) {
	t.Parallel()

	netJSON := []byte(`{"dhcp-test":true}`)
	sum := sha256.Sum256(netJSON)
	var order []string

	mockHost := &actionTestHost{
		routeEvents: make(chan runner.RouteEvent, 1),
		orderLog:    &order,
	}
	mockGW := &actionTestGateway{
		networkHash: hex.EncodeToString(sum[:]),
		orderLog:    &order,
	}

	testCase := runner.Test{
		ID: "slow-dhcp-order",
		Gateway: runner.GatewayConfig{
			NetworkJSON: netJSON,
		},
		Ports: []runner.HostPort{{Namespace: "probe", Link: "nic0"}},
		DHCPv4Server: &runner.DHCPv4ServerSpec{
			Namespace:     "isp",
			Link:          "nic1",
			ServerIP:      netip.MustParseAddr("203.0.113.1"),
			ClientIP:      netip.MustParseAddr("203.0.113.10"),
			PrefixLen:     24,
			RouterIP:      netip.MustParseAddr("203.0.113.1"),
			LeaseDuration: 5 * time.Minute,
			InitialDelay:  0,
		},
		DHCPv6Server: &runner.DHCPv6ServerSpec{
			Namespace:         "isp",
			Link:              "nic1",
			ServerDUID:        []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xff},
			DelegatedPrefix:   netip.MustParsePrefix("2001:db8:10::/48"),
			T1:                6 * time.Second,
			T2:                10 * time.Second,
			PreferredLifetime: 16 * time.Second,
			ValidLifetime:     20 * time.Second,
		},
		WatchNS:      "probe",
		WatchedRoute: netip.MustParsePrefix("0.0.0.0/0"),
		MTUs:         []int{1500},
		Streams:      []runner.Stream{{Name: "ipv4-out"}},
		Action: func(_ context.Context, host runner.Host, _ runner.Gateway) error {
			host.SetDHCPv4Delay(5 * time.Second)

			return nil
		},
	}

	results := runner.Run(
		t.Context(),
		testCase,
		runner.RunOptions{Settle: time.Millisecond},
		mockHost,
		mockGW,
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 1 || results[0].Status != runner.StatusPass {
		t.Fatalf("results = %+v, want single pass", results)
	}

	if mockHost.dhcpStarted.Load() != 1 || mockHost.dhcpStopped.Load() != 1 {
		t.Fatalf(
			"DHCPv4 lifecycle = (started=%d stopped=%d), want (1, 1)",
			mockHost.dhcpStarted.Load(),
			mockHost.dhcpStopped.Load(),
		)
	}

	if mockHost.dhcpv6Started.Load() != 1 || mockHost.dhcpv6Stopped.Load() != 1 {
		t.Fatalf(
			"DHCPv6 lifecycle = (started=%d stopped=%d), want (1, 1)",
			mockHost.dhcpv6Started.Load(),
			mockHost.dhcpv6Stopped.Load(),
		)
	}

	if got := time.Duration(mockHost.dhcpLastDelay.Load()); got != 5*time.Second {
		t.Fatalf("SetDHCPv4Delay = %s, want 5s", got)
	}

	wantOrder := []string{
		"start-dhcpv4",
		"start-dhcpv6",
		"install-config",
		"undo-config",
		"stop-dhcpv6",
		"stop-dhcpv4",
	}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("lifecycle order = %v, want %v", order, wantOrder)
	}
}

func TestRunActionOnlyExecutesWithoutStreams(t *testing.T) {
	t.Parallel()

	netJSON := []byte(`{"action-only":true}`)
	sum := sha256.Sum256(netJSON)

	mockHost := &actionTestHost{
		routeEvents: make(chan runner.RouteEvent, 1),
	}
	mockGW := &actionTestGateway{
		networkHash:  hex.EncodeToString(sum[:]),
		activeAlerts: []string{"conntrack-utilization"},
	}

	testCase := runner.Test{
		ID: "action-only-alerts",
		Gateway: runner.GatewayConfig{
			NetworkJSON: netJSON,
		},
		Ports:        []runner.HostPort{{Namespace: "probe", Link: "nic0"}},
		WatchNS:      "probe",
		WatchedRoute: netip.MustParsePrefix("0.0.0.0/0"),
		MTUs:         []int{1500},
		Streams:      nil,
		Throughput:   nil,
		Offload: &runner.OffloadCheck{
			RequireOffloadedFlows: false,
			MinChipSharePercent:   0,
			RequireAlerts:         []string{"conntrack-utilization"},
		},
		Action: func(ctx context.Context, host runner.Host, _ runner.Gateway) error {
			return host.SendMultiTupleUDP(
				ctx,
				runner.MultiTupleUDPSpec{
					SendNS:      "probe",
					SrcIP:       netip.MustParseAddr("10.0.0.2"),
					Dst:         netip.MustParseAddrPort("198.51.100.2:42500"),
					BaseSrcPort: 43000,
					FlowCount:   20,
					Repeat:      1,
					Interval:    0,
				},
			)
		},
	}

	results := runner.Run(
		t.Context(),
		testCase,
		runner.RunOptions{Settle: time.Millisecond},
		mockHost,
		mockGW,
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}

	res := results[0]
	if res.Status != runner.StatusPass {
		t.Fatalf("status = %q (%s), want pass", res.Status, res.Reason)
	}

	if mockHost.runStreamsCalled.Load() != 0 {
		t.Fatalf("RunStreams called %d times, want 0", mockHost.runStreamsCalled.Load())
	}

	if mockHost.multiTupleCalls.Load() != 1 {
		t.Fatalf("SendMultiTupleUDP called %d times, want 1", mockHost.multiTupleCalls.Load())
	}

	if res.CardMetrics == nil || !res.CardMetrics.OffloadVerified {
		t.Fatalf("CardMetrics = %+v, want OffloadVerified=true", res.CardMetrics)
	}
}

func TestRunActionBeforeTrafficExecutesBetweenMetricsAndStreams(t *testing.T) {
	t.Parallel()

	netJSON := []byte(`{"action-before-traffic":true}`)
	sum := sha256.Sum256(netJSON)
	var events []string

	mockHost := &actionTestHost{
		routeEvents: make(chan runner.RouteEvent, 1),
	}
	mockGW := &actionTestGateway{
		networkHash: hex.EncodeToString(sum[:]),
	}

	actionCalledBeforeStreams := false
	metricsBeforeAction := uint64(0)

	testCase := runner.Test{
		ID: "action-before-traffic",
		Gateway: runner.GatewayConfig{
			NetworkJSON: netJSON,
		},
		Ports:               []runner.HostPort{{Namespace: "probe", Link: "nic0"}},
		WatchNS:             "probe",
		WatchedRoute:        netip.MustParsePrefix("0.0.0.0/0"),
		MTUs:                []int{1500},
		Streams:             []runner.Stream{{Name: "ipv4-out"}},
		ActionBeforeTraffic: true,
		Action: func(_ context.Context, _ runner.Host, _ runner.Gateway) error {
			metricsBeforeAction = mockGW.seq.Load()
			actionCalledBeforeStreams = mockHost.runStreamsCalled.Load() == 0
			events = append(events, "action")

			return nil
		},
	}

	results := runner.Run(
		t.Context(),
		testCase,
		runner.RunOptions{Settle: time.Millisecond},
		mockHost,
		mockGW,
		slog.New(slog.DiscardHandler),
	)

	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}

	res := results[0]
	if res.Status != runner.StatusPass {
		t.Fatalf("status = %q (%s), want pass", res.Status, res.Reason)
	}

	if len(events) != 1 || events[0] != "action" {
		t.Fatalf("events = %v, want [action]", events)
	}

	if metricsBeforeAction < 2 {
		t.Fatalf(
			"CardMetrics calls before Action = %d, want >= 2 (before-metrics sampled)",
			metricsBeforeAction,
		)
	}

	if !actionCalledBeforeStreams {
		t.Fatal("Action ran after RunStreams started; want Action before RunStreams")
	}

	if mockHost.runStreamsCalled.Load() != 1 {
		t.Fatalf("RunStreams called %d times, want 1", mockHost.runStreamsCalled.Load())
	}
}

func TestRunWatchAfterActionDefersWatchUntilPostActionRoutes(t *testing.T) {
	t.Parallel()

	netJSON := []byte(`{"watch-after-action":true}`)
	sum := sha256.Sum256(netJSON)
	requiredRoutes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}

	t.Run(
		"defers watch across action and passes",
		func(t *testing.T) {
			t.Parallel()

			var order []string
			watchCallsDuringAction := int32(-1)

			mockHost := &actionTestHost{
				routeEvents:   make(chan runner.RouteEvent, 1),
				watchOrderLog: &order,
			}
			mockGW := &actionTestGateway{
				networkHash: hex.EncodeToString(sum[:]),
				bgpStatusVal: runner.BGPStatus{
					Announcing:     true,
					AllEstablished: true,
					Peers: []runner.BGPPeerStatus{
						{
							Address:      "10.0.0.2",
							AFI:          "ipv4",
							SessionState: "ESTABLISHED",
							Established:  true,
						},
						{
							Address:      "fd00:10::2",
							AFI:          "ipv6",
							SessionState: "ESTABLISHED",
							Established:  true,
						},
					},
				},
			}

			testCase := runner.Test{
				ID:                  "watch-after-action-pass",
				Gateway:             runner.GatewayConfig{NetworkJSON: netJSON},
				Ports:               []runner.HostPort{{Namespace: "probe", Link: "nic0"}},
				RequiredRoutes:      requiredRoutes,
				WatchNS:             "probe",
				WatchedRoute:        netip.MustParsePrefix("0.0.0.0/0"),
				MTUs:                []int{1500},
				Streams:             []runner.Stream{{Name: "ipv4-out"}},
				ActionBeforeTraffic: true,
				WatchAfterAction:    true,
				Action: func(_ context.Context, _ runner.Host, _ runner.Gateway) error {
					watchCallsDuringAction = mockHost.watchRouteCalled.Load()
					order = append(order, "action")

					return nil
				},
			}

			results := runner.Run(
				t.Context(),
				testCase,
				runner.RunOptions{Settle: time.Millisecond},
				mockHost,
				mockGW,
				slog.New(slog.DiscardHandler),
			)

			if len(results) != 1 || results[0].Status != runner.StatusPass {
				t.Fatalf("results = %+v, want single pass", results)
			}

			if watchCallsDuringAction != 0 {
				t.Fatalf("WatchRoute calls during Action = %d, want 0", watchCallsDuringAction)
			}

			if mockHost.watchRouteCalled.Load() != 1 {
				t.Fatalf("WatchRoute total calls = %d, want 1", mockHost.watchRouteCalled.Load())
			}

			wantOrder := []string{
				"wait-route:0.0.0.0/0",
				"wait-route:::/0",
				"action",
				"wait-route:0.0.0.0/0",
				"wait-route:::/0",
				"watch-route",
				"run-streams",
			}
			if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
				t.Fatalf("execution order = %v, want %v", order, wantOrder)
			}
		},
	)

	t.Run(
		"route removal during traffic still fails",
		func(t *testing.T) {
			t.Parallel()

			mockHost := &actionTestHost{
				routeEvents: make(chan runner.RouteEvent, 1),
			}
			mockHost.onRunStreams = func() {
				mockHost.routeEvents <- runner.RouteEvent{Removed: true}
			}
			mockGW := &actionTestGateway{
				networkHash: hex.EncodeToString(sum[:]),
				bgpStatusVal: runner.BGPStatus{
					Announcing:     true,
					AllEstablished: true,
					Peers: []runner.BGPPeerStatus{
						{
							Address:      "10.0.0.2",
							AFI:          "ipv4",
							SessionState: "ESTABLISHED",
							Established:  true,
						},
						{
							Address:      "fd00:10::2",
							AFI:          "ipv6",
							SessionState: "ESTABLISHED",
							Established:  true,
						},
					},
				},
			}

			testCase := runner.Test{
				ID:                  "watch-after-action-fail-during-traffic",
				Gateway:             runner.GatewayConfig{NetworkJSON: netJSON},
				Ports:               []runner.HostPort{{Namespace: "probe", Link: "nic0"}},
				RequiredRoutes:      requiredRoutes,
				WatchNS:             "probe",
				WatchedRoute:        netip.MustParsePrefix("0.0.0.0/0"),
				MTUs:                []int{1500},
				Streams:             []runner.Stream{{Name: "ipv4-out"}},
				ActionBeforeTraffic: true,
				WatchAfterAction:    true,
				Action: func(_ context.Context, _ runner.Host, _ runner.Gateway) error {
					return nil
				},
			}

			results := runner.Run(
				t.Context(),
				testCase,
				runner.RunOptions{Settle: time.Millisecond},
				mockHost,
				mockGW,
				slog.New(slog.DiscardHandler),
			)

			if len(results) != 1 {
				t.Fatalf("len(results) = %d, want 1", len(results))
			}

			if results[0].Status != runner.StatusFail || !results[0].RouteRemoved {
				t.Fatalf(
					"result = (status=%q routeRemoved=%t reason=%q), want fail with RouteRemoved=true",
					results[0].Status,
					results[0].RouteRemoved,
					results[0].Reason,
				)
			}
		},
	)
}
