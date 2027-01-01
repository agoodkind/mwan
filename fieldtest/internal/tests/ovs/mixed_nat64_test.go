package ovs

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var (
	errFakeRejectedConfig = errors.New("rejected invalid NAT64 config")
	errFakeFailoverFault  = errors.New("simulated failover TCP failure")
)

type fakeMixedNAT64Traffic struct {
	tcpSpecs  []runner.ColdTCPSpec
	udpSpecs  []runner.UDPEchoBurstSpec
	failOnTCP int
	tcpReport *runner.ColdTCPReport
	udpReport *runner.UDPEchoBurstReport
}

func (fake *fakeMixedNAT64Traffic) RunColdTCP(
	_ context.Context,
	spec runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	fake.tcpSpecs = append(fake.tcpSpecs, spec)
	if fake.failOnTCP > 0 && len(fake.tcpSpecs) == fake.failOnTCP {
		return runner.ColdTCPReport{}, errFakeFailoverFault
	}

	if fake.tcpReport != nil {
		return *fake.tcpReport, nil
	}

	return runner.ColdTCPReport{
		Attempted:   spec.Sessions,
		Succeeded:   spec.Sessions,
		Failed:      0,
		ResetErrors: 0,
		WrongSrcIP:  0,
		Targets:     nil,
	}, nil
}

func (fake *fakeMixedNAT64Traffic) RunUDPEchoBurst(
	_ context.Context,
	spec runner.UDPEchoBurstSpec,
) (runner.UDPEchoBurstReport, error) {
	fake.udpSpecs = append(fake.udpSpecs, spec)
	if fake.udpReport != nil {
		return *fake.udpReport, nil
	}

	return runner.UDPEchoBurstReport{
		Attempted:     1000,
		Replied:       1000,
		TimedOut:      0,
		RepliesPerSec: 250.0,
	}, nil
}

type fakeMixedNAT64Config struct {
	checked       int
	acceptInvalid bool
}

func (fake *fakeMixedNAT64Config) CheckNetwork(
	_ context.Context,
	_ []byte,
) (string, error) {
	fake.checked++
	if fake.acceptInvalid {
		return "ok", nil
	}

	return "", errFakeRejectedConfig
}

type fakeMixedNAT64Health struct {
	setCalls    []bool
	waitCalls   []bool
	settleCalls int
}

func (fake *fakeMixedNAT64Health) SetISPAHealthy(_ context.Context, healthy bool) error {
	fake.setCalls = append(fake.setCalls, healthy)

	return nil
}

func (fake *fakeMixedNAT64Health) WaitProviderHealth(
	_ context.Context,
	wantISPAHealthy bool,
) error {
	fake.waitCalls = append(fake.waitCalls, wantISPAHealthy)

	return nil
}

func (fake *fakeMixedNAT64Health) WaitSettle(_ context.Context, _ time.Duration) error {
	fake.settleCalls++

	return nil
}

func TestMixedNAT64ScenariosAreWellFormed(t *testing.T) {
	t.Parallel()

	scenarios := []struct {
		name string
		test func() runner.Test
	}{
		{name: mixedNAT64SIITID, test: MixedNAT64SIIT},
		{name: mixedNAT64DynamicPoolID, test: MixedNAT64DynamicPool},
		{name: mixedNAT64StatefulBIBID, test: MixedNAT64StatefulBIB},
	}

	for _, sc := range scenarios {
		t.Run(
			sc.name,
			func(t *testing.T) {
				t.Parallel()

				tc := sc.test()
				if tc.ID != sc.name {
					t.Fatalf("got test ID %q, want %q", tc.ID, sc.name)
				}

				if len(tc.MTUs) != 2 {
					t.Fatalf("got %d MTUs, want 2 (1500 and 1600)", len(tc.MTUs))
				}

				if !json.Valid(tc.Gateway.NetworkJSON) {
					t.Fatalf("%s embedded network.json is not valid JSON", sc.name)
				}

				if tc.Throughput == nil || len(tc.Throughput.Phases) != mixedNAT64ThroughputPhases {
					t.Fatalf(
						"%s throughput phases = %v, want 12 uncapped TCP/UDP direct and VXLAN phases",
						sc.name,
						tc.Throughput,
					)
				}

				if tc.Throughput.MTUPortStride != mixedNAT64MTUPortStride ||
					tc.Throughput.Bitrate != "" ||
					tc.Throughput.ParallelStreams != speedParallelTCP {
					t.Fatalf("%s base throughput spec = %+v", sc.name, tc.Throughput)
				}

				vxlanUDP := tc.Throughput.Phases[11]
				if vxlanUDP.Name != "vxlan-udp-bidirectional" || !vxlanUDP.Bidirectional ||
					vxlanUDP.Spec == nil || vxlanUDP.Spec.Protocol != protocolNameUDP ||
					vxlanUDP.Spec.Bitrate != udpUncappedBit ||
					vxlanUDP.Spec.UploadLink != table0VXLANLink ||
					vxlanUDP.Spec.DownloadLink != linkISPB {
					t.Fatalf("%s stacked VXLAN UDP phase = %+v", sc.name, vxlanUDP)
				}

				vxlanPort := tc.Ports[len(tc.Ports)-1]
				if vxlanPort.Link != table0VXLANLink || len(vxlanPort.Routes) != 1 ||
					len(vxlanPort.Neighbors) != 2 {
					t.Fatalf(
						"%s vxlan0 port = %+v, want IPv6 route and v4+v6 neighbors",
						sc.name,
						vxlanPort,
					)
				}
			},
		)
	}
}

func TestRunMixedNAT64WorkflowHappyPath(t *testing.T) {
	t.Parallel()

	spec := mixedNAT64Spec{
		id:          mixedNAT64StatefulBIBID,
		summary:     "stateful bib workflow",
		networkJSON: ovsMixedNAT64StatefulBIBNetworkJSON,
		clientV6s: []netip.Addr{
			netip.MustParseAddr(mixedNAT64PrimaryClientV6),
			netip.MustParseAddr(mixedNAT64SLAACClientV6),
		},
		expectedISPAv4: netip.MustParseAddr(mixedNAT64ISPABIBWANV4),
		expectedISPBv4: netip.MustParseAddr(mixedNAT64ISPBBIBWANV4),
		invalidVariants: []nat64InvalidVariant{
			{name: "bad-prefix", payload: []byte(`{}`)},
			{name: "bad-ports", payload: []byte(`{}`)},
		},
	}

	traffic := &fakeMixedNAT64Traffic{
		tcpSpecs:  nil,
		udpSpecs:  nil,
		failOnTCP: 0,
		tcpReport: nil,
		udpReport: nil,
	}
	configPort := &fakeMixedNAT64Config{checked: 0, acceptInvalid: false}
	health := &fakeMixedNAT64Health{setCalls: nil, waitCalls: nil, settleCalls: 0}
	deps := mixedNAT64Deps{traffic: traffic, config: configPort, health: health}

	if err := runMixedNAT64Workflow(t.Context(), spec, deps, 0); err != nil {
		t.Fatalf("runMixedNAT64Workflow returned error: %v", err)
	}

	if configPort.checked != 2 {
		t.Fatalf("checked %d invalid variants, want 2", configPort.checked)
	}

	// 2 native TCP + 2 client NAT64 TCP + 1 failover NAT64 TCP.
	if len(traffic.tcpSpecs) != 5 {
		t.Fatalf("got %d TCP specs, want 5", len(traffic.tcpSpecs))
	}

	// 1 native IPv4 UDP + 2 client NAT64 UDP + 1 failover NAT64 UDP.
	if len(traffic.udpSpecs) != 4 {
		t.Fatalf("got %d UDP specs, want 4", len(traffic.udpSpecs))
	}

	wantDstV6 := netip.MustParseAddr(mixedNAT64TargetV6)
	wantListenV4 := netip.MustParseAddr(mixedNAT64TargetV4)
	if traffic.tcpSpecs[2].Dst.Addr() != wantDstV6 ||
		traffic.tcpSpecs[2].ListenAddr.Addr() != wantListenV4 {
		t.Fatalf(
			"NAT64 TCP endpoints = dst %s listen %s, want %s / %s",
			traffic.tcpSpecs[2].Dst,
			traffic.tcpSpecs[2].ListenAddr,
			wantDstV6,
			wantListenV4,
		)
	}

	if len(health.setCalls) != 2 || health.setCalls[0] || !health.setCalls[1] {
		t.Fatalf("SetISPAHealthy calls = %v, want [false true]", health.setCalls)
	}

	if len(health.waitCalls) != 3 || !health.waitCalls[0] || health.waitCalls[1] ||
		!health.waitCalls[2] {
		t.Fatalf("WaitProviderHealth calls = %v, want [true false true]", health.waitCalls)
	}

	if health.settleCalls != 1 {
		t.Fatalf("WaitSettle calls = %d, want 1", health.settleCalls)
	}
}

func TestRunMixedNAT64WorkflowRejectsAcceptedInvalidConfig(t *testing.T) {
	t.Parallel()

	spec := mixedNAT64Spec{
		id:              mixedNAT64SIITID,
		summary:         "siit invalid",
		networkJSON:     ovsMixedNAT64SIITNetworkJSON,
		clientV6s:       []netip.Addr{netip.MustParseAddr(mixedNAT64PrimaryClientV6)},
		expectedISPAv4:  netip.MustParseAddr(mixedNAT64ISPAWANV4),
		expectedISPBv4:  netip.MustParseAddr(mixedNAT64ISPBWANV4),
		invalidVariants: []nat64InvalidVariant{{name: "bad", payload: []byte(`{}`)}},
	}

	traffic := &fakeMixedNAT64Traffic{
		tcpSpecs:  nil,
		udpSpecs:  nil,
		failOnTCP: 0,
		tcpReport: nil,
		udpReport: nil,
	}
	configPort := &fakeMixedNAT64Config{checked: 0, acceptInvalid: true}
	health := &fakeMixedNAT64Health{setCalls: nil, waitCalls: nil, settleCalls: 0}
	deps := mixedNAT64Deps{traffic: traffic, config: configPort, health: health}

	err := runMixedNAT64Workflow(t.Context(), spec, deps, 0)
	if !errors.Is(err, errMixedNAT64InvalidAccepted) {
		t.Fatalf("got error %v, want errMixedNAT64InvalidAccepted", err)
	}

	if len(traffic.tcpSpecs) != 0 || len(traffic.udpSpecs) != 0 {
		t.Fatalf("traffic ran despite accepted invalid config")
	}
}

func TestRunMixedNAT64WorkflowRestoresISPAOnFailoverError(t *testing.T) {
	t.Parallel()

	spec := mixedNAT64Spec{
		id:              mixedNAT64SIITID,
		summary:         "siit failover error",
		networkJSON:     ovsMixedNAT64SIITNetworkJSON,
		clientV6s:       []netip.Addr{netip.MustParseAddr(mixedNAT64PrimaryClientV6)},
		expectedISPAv4:  netip.MustParseAddr(mixedNAT64ISPAWANV4),
		expectedISPBv4:  netip.MustParseAddr(mixedNAT64ISPBWANV4),
		invalidVariants: nil,
	}

	// 2 native TCP + 1 steady NAT64 TCP -> 4th TCP call is failover NAT64 TCP.
	traffic := &fakeMixedNAT64Traffic{
		tcpSpecs:  nil,
		udpSpecs:  nil,
		failOnTCP: 4,
		tcpReport: nil,
		udpReport: nil,
	}
	configPort := &fakeMixedNAT64Config{checked: 0, acceptInvalid: false}
	health := &fakeMixedNAT64Health{setCalls: nil, waitCalls: nil, settleCalls: 0}
	deps := mixedNAT64Deps{traffic: traffic, config: configPort, health: health}

	err := runMixedNAT64Workflow(t.Context(), spec, deps, 0)
	if !errors.Is(err, errMixedNAT64TCPFailed) {
		t.Fatalf("got error %v, want errMixedNAT64TCPFailed", err)
	}

	if len(health.setCalls) != 2 || health.setCalls[0] || !health.setCalls[1] {
		t.Fatalf("deferred restore did not run: SetISPAHealthy calls = %v", health.setCalls)
	}
}
