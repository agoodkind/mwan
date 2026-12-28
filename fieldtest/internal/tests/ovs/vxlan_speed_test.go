package ovs

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestSingleISPVXLANSpeedSpec(t *testing.T) {
	t.Parallel()

	tc := SingleISPVXLANSpeed()

	if tc.ID != "single-isp-vxlan-speed" {
		t.Fatalf("ID = %q, want single-isp-vxlan-speed", tc.ID)
	}

	if !bytes.Equal(tc.Gateway.NetworkJSON, vxlanSpeedNetworkJSON) {
		t.Fatal("Gateway.NetworkJSON does not use vxlan_speed_network.json")
	}

	if !bytes.Equal(tc.Gateway.ConfigTOML, speedConfigTOML) {
		t.Fatal("Gateway.ConfigTOML does not reuse speed_config.toml")
	}

	if !bytes.Equal(tc.BIRDConfig, speedBIRDConf) {
		t.Fatal("BIRDConfig does not reuse speed_bird.conf")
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

	assertSingleISPVXLANSpeedThroughput(t, tc.Throughput)
	assertSingleISPVXLANSpeedPort(t, tc.Ports)
	assertSingleISPVXLANSpeedFlows(t, tc.Gateway.NetworkJSON)
}

func assertSingleISPVXLANSpeedThroughput(t *testing.T, tp *runner.ThroughputSpec) {
	t.Helper()

	if tp == nil {
		t.Fatal("Throughput = nil, want non-nil")
	}

	if tp.Protocol != "tcp" || tp.ParallelStreams != 16 || tp.Duration != 60*time.Second ||
		tp.Bitrate != "" || tp.ServerNS != "isp" || tp.ServerBind != "198.51.100.2" ||
		tp.ClientNS != "probe" || tp.TargetAddr != "198.51.100.2" ||
		tp.UploadLink != "nic0" || tp.DownloadLink != "nic1" {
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

func assertSingleISPVXLANSpeedPort(t *testing.T, ports []runner.HostPort) {
	t.Helper()

	var vxlanPort *runner.HostPort

	for idx := range ports {
		if ports[idx].Link == "vxlan0" {
			vxlanPort = &ports[idx]

			break
		}
	}

	if vxlanPort == nil {
		t.Fatal("missing vxlan0 HostPort in isp namespace")
	}

	if vxlanPort.Namespace != "isp" || vxlanPort.ParentLink != "nic1" ||
		vxlanPort.MAC != "00:00:5e:00:53:31" || vxlanPort.Tunnel == nil ||
		vxlanPort.Tunnel.Type != "vxlan" || vxlanPort.Tunnel.VNI != 100 ||
		vxlanPort.Tunnel.Port != 4789 {
		t.Fatalf("vxlan0 HostPort = %+v, unexpected tunnel configuration", vxlanPort)
	}

	if len(vxlanPort.Neighbors) != 1 ||
		vxlanPort.Neighbors[0].IP != netip.MustParseAddr("198.51.103.10") ||
		vxlanPort.Neighbors[0].MAC != "00:00:5e:00:53:32" {
		t.Fatalf("vxlan0 Neighbors = %+v, want static neighbor 198.51.103.10", vxlanPort.Neighbors)
	}
}

func assertSingleISPVXLANSpeedFlows(t *testing.T, rawJSON []byte) {
	t.Helper()

	var doc struct {
		Interfaces struct {
			OVS struct {
				OpenFlow struct {
					Flow []struct {
						Name  string `json:"name"`
						Match struct {
							InPort   string `json:"in-port"`
							Protocol string `json:"protocol"`
							IPv4Dst  string `json:"ipv4-dst"`
							TPDst    int    `json:"tp-dst"`
							TunnelID string `json:"tunnel-id"`
						} `json:"match"`
						Action []struct {
							Output string `json:"output"`
						} `json:"action"`
					} `json:"flow"`
				} `json:"openflow"`
			} `json:"goodkind-mwan-steering:ovs"`
		} `json:"ietf-interfaces:interfaces"`
	}

	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		t.Fatalf("unmarshal vxlan_speed_network.json: %v", err)
	}

	var hasVXLANIn, hasReturn, hasEncapNew, hasEncapKnown bool

	for _, flow := range doc.Interfaces.OVS.OpenFlow.Flow {
		lastOutput := ""
		if len(flow.Action) > 0 {
			lastOutput = flow.Action[len(flow.Action)-1].Output
		}

		switch flow.Name {
		case "isp-vxlan-in":
			hasVXLANIn = flow.Match.InPort == "p0" && flow.Match.Protocol == "udp" &&
				flow.Match.IPv4Dst == "203.0.113.10" && flow.Match.TPDst == 4789 &&
				lastOutput == "en3f0pf0sf12"
		case "shared-return":
			hasReturn = flow.Match.InPort == "vxlan0" && flow.Match.TunnelID == "100" &&
				flow.Match.IPv4Dst == "198.51.103.10"
		case "shared-new":
			hasEncapNew = lastOutput == "vxlan0"
		case "shared-known":
			hasEncapKnown = lastOutput == "vxlan0"
		}
	}

	if !hasVXLANIn || !hasReturn || !hasEncapNew || !hasEncapKnown {
		t.Fatalf(
			"VXLAN flow checks = (vxlanIn=%t return=%t encapNew=%t encapKnown=%t), want all true",
			hasVXLANIn,
			hasReturn,
			hasEncapNew,
			hasEncapKnown,
		)
	}
}

func TestSingleISPVXLANSpeedPortsUniqueAcrossPhasesAndMTUs(t *testing.T) {
	t.Parallel()

	tc := SingleISPVXLANSpeed()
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

func TestSingleISPVXLANSpeedEvaluation(t *testing.T) {
	t.Parallel()

	tc := SingleISPVXLANSpeed()

	validPhases := func() []runner.ThroughputPhaseReport {
		return []runner.ThroughputPhaseReport{
			{
				Name: "upload",
				Report: runner.ThroughputReport{
					Protocol:        "tcp",
					DurationSeconds: 60.0,
					UploadMbps:      19500.0,
					TotalMbps:       19500.0,
					UploadPPS:       1620000.0,
					TotalPPS:        1620000.0,
				},
			},
			{
				Name: "download",
				Report: runner.ThroughputReport{
					Protocol:        "tcp",
					DurationSeconds: 60.0,
					DownloadMbps:    21000.0,
					TotalMbps:       21000.0,
					DownloadPPS:     1750000.0,
					TotalPPS:        1750000.0,
				},
			},
			{
				Name: "bidirectional",
				Report: runner.ThroughputReport{
					Protocol:        "tcp",
					DurationSeconds: 60.0,
					UploadMbps:      17000.0,
					DownloadMbps:    17500.0,
					TotalMbps:       34500.0,
					UploadPPS:       1410000.0,
					DownloadPPS:     1450000.0,
					TotalPPS:        2860000.0,
				},
			},
		}
	}

	zeroPhase := func() []runner.ThroughputPhaseReport {
		phases := validPhases()
		phases[1].Report.DownloadMbps = 0
		phases[1].Report.TotalMbps = 0
		phases[1].Report.DownloadPPS = 0
		phases[1].Report.TotalPPS = 0

		return phases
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

	cases := []struct {
		name         string
		phases       []runner.ThroughputPhaseReport
		chipShare    uint32
		stuckDrops   uint32
		routeRemoved bool
		wantStatus   runner.Status
	}{
		{
			name:         "passes with 96 percent offload and non-zero phases",
			phases:       validPhases(),
			chipShare:    96,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusPass,
		},
		{
			name:         "fails when chip share drops below 90 percent",
			phases:       validPhases(),
			chipShare:    89,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when stuck drop flows appear",
			phases:       validPhases(),
			chipShare:    96,
			stuckDrops:   1,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when BGP default route disappears",
			phases:       validPhases(),
			chipShare:    96,
			stuckDrops:   0,
			routeRemoved: true,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "not measured when a phase reports zero Mbps and PPS",
			phases:       zeroPhase(),
			chipShare:    96,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusNotMeasured,
		},
	}

	for _, item := range cases {
		t.Run(
			item.name,
			func(t *testing.T) {
				t.Parallel()

				throughput := &runner.ThroughputReport{
					Protocol:        "tcp",
					DurationSeconds: 180.0,
					UploadMbps:      17000.0,
					DownloadMbps:    17500.0,
					TotalMbps:       34500.0,
					UploadPPS:       1410000.0,
					DownloadPPS:     1450000.0,
					TotalPPS:        2860000.0,
					Phases:          item.phases,
				}

				res := runner.EvaluateThroughput(
					tc,
					mtuStandard,
					throughput,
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
