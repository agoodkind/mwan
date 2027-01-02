package ovs

// Dual-ISP mixed-traffic NAT64 scenarios (MWAN-893, MWAN-894, MWAN-895) test
// our main real-world workload across isp-a (VLAN 101) and isp-b (VLAN 102)
// with VXLAN tunnel vxlan0, dynamic BGP return routing, and weighted select
// load balancing at MTU 1500 and MTU 1600. Each scenario exercises native IPv4
// NAT44 TCP and UDP, native IPv6 NPTv6 TCP and UDP, and IPv6-only client TCP
// and UDP targeting 64:ff9b::/96 translated on BlueField-2 using stateless
// SIIT, a dynamic per-client IPv4 pool, or a stateful RFC 6146 BIB.
//
// Example:
//
//	Running ovs-mixed-nat64-siit verifies invalid NAT64 config rejections,
//	runs native IPv4, native IPv6, and 64:ff9b::/96 TCP and UDP traffic
//	simultaneously across isp-a and isp-b, verifies failover to isp-b, and
//	enforces >= 90% OVS-DOCA hardware offload with zero drops.

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_mixed_nat64_siit_network.json
var ovsMixedNAT64SIITNetworkJSON []byte

//go:embed configs/ovs_mixed_nat64_dynamic_pool_network.json
var ovsMixedNAT64DynamicPoolNetworkJSON []byte

//go:embed configs/ovs_mixed_nat64_stateful_bib_network.json
var ovsMixedNAT64StatefulBIBNetworkJSON []byte

const (
	mixedNAT64SIITID        = "ovs-mixed-nat64-siit"
	mixedNAT64DynamicPoolID = "ovs-mixed-nat64-dynamic-pool"
	mixedNAT64StatefulBIBID = "ovs-mixed-nat64-stateful-bib"

	mixedNAT64PrimaryClientV6 = "fd00:10::2"
	mixedNAT64SLAACClientV6   = "fd00:10::a1b2:c3d4"
	mixedNAT64TargetV6        = "64:ff9b::c633:6702"
	mixedNAT64TargetV4        = "198.51.103.2"
	mixedNAT64NativeTargetV6  = "2001:db8:22::2"
	mixedNAT64VXLANClientV4   = "10.10.0.2"
	mixedNAT64VXLANClientV6   = "fd00:10:0:1::2"
	mixedNAT64VXLANGatewayV6  = "fd00:10:0:1::1"
	mixedNAT64DirectSpeedV6   = "64:ff9b::c633:6402"
	mixedNAT64DirectSpeedV4   = "198.51.100.2"
	mixedNAT64VXLANSpeedV6    = "64:ff9b::c633:6602"
	mixedNAT64VXLANSpeedV4    = "198.51.102.2"
	mixedNAT64ISPAWANV4       = "203.0.113.10"
	mixedNAT64ISPBWANV4       = "198.51.101.10"
	mixedNAT64ISPABIBWANV4    = "203.0.113.11"
	mixedNAT64ISPBBIBWANV4    = "198.51.101.11"
	mixedNAT64VXLANVNI        = 100
	mixedNAT64VXLANPort       = 4789

	mixedNAT64TCPSessions      = 16
	mixedNAT64TCPConcurrency   = 4
	mixedNAT64TCPPayloadBytes  = 16384
	mixedNAT64TCPTimeout       = 5 * time.Second
	mixedNAT64UDPConcurrency   = 4
	mixedNAT64UDPDuration      = 4 * time.Second
	mixedNAT64UDPReplyTimeout  = 2 * time.Second
	mixedNAT64SpeedDuration    = 10 * time.Second
	mixedNAT64MTUPortStride    = 20
	mixedNAT64DirectUDPMTOMin  = 60
	mixedNAT64VXLANUDPMTUMinus = 100
	mixedNAT64ThroughputPhases = 14
	mixedNAT64MaxPassSlots     = 16
	mixedNAT64PassPortStride   = 600
	mixedNAT64ClientPortStride = 32
	mixedNAT64FailoverPortBase = 96
	mixedNAT64BaseNativeV4Port = 27000
	mixedNAT64BaseNativeV6Port = 27040
	mixedNAT64BaseNAT64TCPPort = 27080
	mixedNAT64BaseNAT64UDPPort = 30000
	mixedNAT64MaxNAT64UDPPort  = 30511
	mixedNAT64BaseNativeUDP    = 36000
	mixedNAT64MaxNativeUDP     = 36511
	mixedNAT64DstNativeV4TCP   = 47101
	mixedNAT64DstNativeV6TCP   = 47102
	mixedNAT64DstNAT64TCP      = 47103
	mixedNAT64DstNAT64UDP      = 47104
	mixedNAT64DstFailoverTCP   = 47105
	mixedNAT64DstFailoverUDP   = 47106
	mixedNAT64DstNativeV4UDP   = 47107
	mixedNAT64PortTCPUpload    = 5401
	mixedNAT64PortTCPDownload  = 5402
	mixedNAT64PortTCPBidir     = 5403
	mixedNAT64PortUDPUpload    = 5404
	mixedNAT64PortUDPDownload  = 5405
	mixedNAT64PortUDPBidir     = 5406
	mixedNAT64PortVXLTCPUpload = 5407
	mixedNAT64PortVXLTCPDown   = 5408
	mixedNAT64PortVXLTCPBidir  = 5409
	mixedNAT64PortVXLUDPUpload = 5410
	mixedNAT64PortVXLUDPDown   = 5411
	mixedNAT64PortVXLUDPBidir  = 5412
	mixedNAT64PortUDPGSO       = 5413
	mixedNAT64PortVXLUDPGSO    = 5414
)

var (
	errMixedNAT64InvalidAccepted = errors.New("invalid NAT64 config was accepted by check-network")
	errMixedNAT64TCPFailed       = errors.New("mixed NAT64 TCP verification failed")
	errMixedNAT64UDPFailed       = errors.New("mixed NAT64 UDP verification failed")
)

type mixedNAT64Spec struct {
	id              string
	summary         string
	networkJSON     []byte
	clientV6s       []netip.Addr
	expectedISPAv4  netip.Addr
	expectedISPBv4  netip.Addr
	invalidVariants []nat64InvalidVariant
}

type nat64InvalidVariant struct {
	name    string
	payload []byte
}

// mixedNAT64TrafficPort isolates packet-generation operations from the
// mixed-NAT64 workflow orchestration.
type mixedNAT64TrafficPort interface {
	RunColdTCP(ctx context.Context, spec runner.ColdTCPSpec) (runner.ColdTCPReport, error)
	RunUDPEchoBurst(
		ctx context.Context,
		spec runner.UDPEchoBurstSpec,
	) (runner.UDPEchoBurstReport, error)
}

// mixedNAT64ConfigPort isolates gateway configuration validation from
// the mixed-NAT64 workflow orchestration.
type mixedNAT64ConfigPort interface {
	CheckNetwork(ctx context.Context, networkJSON []byte) (string, error)
}

// mixedNAT64HealthPort isolates ISP health manipulation, convergence
// polling, and settle waits from the mixed-NAT64 workflow orchestration.
type mixedNAT64HealthPort interface {
	SetISPAHealthy(ctx context.Context, healthy bool) error
	WaitProviderHealth(ctx context.Context, wantISPAHealthy bool) error
	WaitSettle(ctx context.Context, duration time.Duration) error
}

// mixedNAT64Deps bundles explicit ports injected into the pure
// mixed-NAT64 orchestration workflow.
type mixedNAT64Deps struct {
	traffic mixedNAT64TrafficPort
	config  mixedNAT64ConfigPort
	health  mixedNAT64HealthPort
}

type liveMixedNAT64HealthAdapter struct {
	host          runner.Host
	gatewayClient runner.Gateway
}

func (adapter liveMixedNAT64HealthAdapter) SetISPAHealthy(
	ctx context.Context,
	healthy bool,
) error {
	return setISPAHealthTargets(ctx, adapter.host, healthy)
}

func (adapter liveMixedNAT64HealthAdapter) WaitProviderHealth(
	ctx context.Context,
	wantISPAHealthy bool,
) error {
	return waitProviderHealth(ctx, adapter.gatewayClient, wantISPAHealthy)
}

func (liveMixedNAT64HealthAdapter) WaitSettle(
	ctx context.Context,
	duration time.Duration,
) error {
	return sleepWithContext(ctx, duration)
}

// MixedNAT64SIIT returns the
// ovs-mixed-nat64-siit scenario (MWAN-893).
//
// Callstack: cli > tests > [mixed-nat64]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newMixedNAT64Test (mixed_nat64.go)
//
// What it does:
//  1. Installs the dual-ISP VXLAN + VLAN + BGP
//     config using stateless SIIT NAT64 for
//     64:ff9b::/96.
//  2. Verifies invalid NAT64 config rejections,
//     simultaneous IPv4, IPv6, and NAT64 TCP/UDP
//     traffic, failover to isp-b, and hardware
//     offload at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-mixed-nat64-siit".
func MixedNAT64SIIT() runner.Test {
	return newMixedNAT64Test(mixedNAT64Spec{
		id: mixedNAT64SIITID,
		summary: "Verify dual-ISP mixed IPv4, IPv6 NPTv6, VXLAN, BGP, and 64:ff9b::/96 " +
			"stateless SIIT NAT64 with failover and DOCA hardware offload",
		networkJSON: ovsMixedNAT64SIITNetworkJSON,
		clientV6s: []netip.Addr{
			netip.MustParseAddr(mixedNAT64PrimaryClientV6),
		},
		expectedISPAv4: netip.MustParseAddr(mixedNAT64ISPAWANV4),
		expectedISPBv4: netip.MustParseAddr(mixedNAT64ISPBWANV4),
		invalidVariants: []nat64InvalidVariant{
			{
				name: "siit-non-96-prefix",
				payload: bytes.Replace(
					ovsMixedNAT64SIITNetworkJSON,
					[]byte(`"prefix": "64:ff9b::/96"`),
					[]byte(`"prefix": "64:ff9b::/64"`),
					1,
				),
			},
			{
				name: "siit-missing-source-ipv4",
				payload: bytes.Replace(
					ovsMixedNAT64SIITNetworkJSON,
					[]byte(`"source-ipv4": "10.240.65.2"`),
					[]byte(`"zone": 10`),
					1,
				),
			},
		},
	})
}

// MixedNAT64DynamicPool returns the
// ovs-mixed-nat64-dynamic-pool scenario
// (MWAN-894).
//
// Callstack: cli > tests > [mixed-nat64]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newMixedNAT64Test (mixed_nat64.go)
//
// What it does:
//  1. Installs the dual-ISP VXLAN + VLAN + BGP
//     config using dynamic per-client IPv4 pool
//     NAT64 for 64:ff9b::/96.
//  2. Verifies multiple arbitrary SLAAC IPv6
//     clients alongside native IPv4 and IPv6
//     traffic, failover, and hardware offload.
//
// Example:
//
//	The returned Test has ID
//	"ovs-mixed-nat64-dynamic-pool".
func MixedNAT64DynamicPool() runner.Test {
	return newMixedNAT64Test(mixedNAT64Spec{
		id: mixedNAT64DynamicPoolID,
		summary: "Verify dual-ISP mixed IPv4, IPv6 NPTv6, VXLAN, BGP, and 64:ff9b::/96 " +
			"dynamic per-client IPv4 pool NAT64 with failover and DOCA hardware offload",
		networkJSON: ovsMixedNAT64DynamicPoolNetworkJSON,
		clientV6s: []netip.Addr{
			netip.MustParseAddr(mixedNAT64PrimaryClientV6),
			netip.MustParseAddr(mixedNAT64SLAACClientV6),
		},
		expectedISPAv4: netip.MustParseAddr(mixedNAT64ISPAWANV4),
		expectedISPBv4: netip.MustParseAddr(mixedNAT64ISPBWANV4),
		invalidVariants: []nat64InvalidVariant{
			{
				name: "pool-non-96-prefix",
				payload: bytes.Replace(
					ovsMixedNAT64DynamicPoolNetworkJSON,
					[]byte(`"prefix": "64:ff9b::/96"`),
					[]byte(`"prefix": "64:ff9b::/64"`),
					1,
				),
			},
			{
				name: "pool-with-port-range",
				payload: bytes.Replace(
					ovsMixedNAT64DynamicPoolNetworkJSON,
					[]byte(`"pool-end": "10.240.65.254"`),
					[]byte(`"pool-end": "10.240.65.254", "port-min": 40000`),
					1,
				),
			},
		},
	})
}

// MixedNAT64StatefulBIB returns the
// ovs-mixed-nat64-stateful-bib scenario
// (MWAN-895).
//
// Callstack: cli > tests > [mixed-nat64]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newMixedNAT64Test (mixed_nat64.go)
//
// What it does:
//  1. Installs the dual-ISP VXLAN + VLAN + BGP
//     config using stateful RFC 6146 BIB NAT64
//     mapping IPv6 clients directly to WAN IPv4
//     addresses and ports.
//  2. Verifies multi-client port sharing, native
//     IPv4 and IPv6 traffic, failover, and DOCA
//     hardware offload at MTU 1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-mixed-nat64-stateful-bib".
func MixedNAT64StatefulBIB() runner.Test {
	return newMixedNAT64Test(mixedNAT64Spec{
		id: mixedNAT64StatefulBIBID,
		summary: "Verify dual-ISP mixed IPv4, IPv6 NPTv6, VXLAN, BGP, and 64:ff9b::/96 " +
			"stateful RFC 6146 BIB NAT64 with failover and DOCA hardware offload",
		networkJSON: ovsMixedNAT64StatefulBIBNetworkJSON,
		clientV6s: []netip.Addr{
			netip.MustParseAddr(mixedNAT64PrimaryClientV6),
			netip.MustParseAddr(mixedNAT64SLAACClientV6),
		},
		expectedISPAv4: netip.MustParseAddr(mixedNAT64ISPABIBWANV4),
		expectedISPBv4: netip.MustParseAddr(mixedNAT64ISPBBIBWANV4),
		invalidVariants: []nat64InvalidVariant{
			{
				name: "bib-non-96-prefix",
				payload: bytes.Replace(
					ovsMixedNAT64StatefulBIBNetworkJSON,
					[]byte(`"prefix": "64:ff9b::/96"`),
					[]byte(`"prefix": "64:ff9b::/64"`),
					1,
				),
			},
			{
				name: "bib-inverted-ports",
				payload: bytes.Replace(
					ovsMixedNAT64StatefulBIBNetworkJSON,
					[]byte(`"port-max": 49999`),
					[]byte(`"port-max": 39999`),
					1,
				),
			},
		},
	})
}

func newMixedNAT64Test(spec mixedNAT64Spec) runner.Test {
	return runner.Test{
		ID:          spec.id,
		Summary:     spec.summary,
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: spec.networkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        mixedNAT64Ports(),
		BIRDConfig:   pfBGPVXLANLBBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               mixedNAT64ThroughputSpec(),
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newMixedNAT64Action(spec),
		ActionBeforeTraffic:      true,
		ActionCleanup:            multiISPDegradedCleanup,
		WatchAfterAction:         false,
	}
}

func mixedNAT64Ports() []runner.HostPort {
	ports := multiISPPorts()
	ports[0].Addrs = append(ports[0].Addrs, netip.MustParsePrefix(mixedNAT64SLAACClientV6+"/64"))
	ports = append(
		ports,
		runner.HostPort{
			Namespace:  probeNamespace,
			Link:       "vxlan0",
			ParentLink: linkProbeNIC,
			VLANID:     0,
			Tunnel: &runner.HostTunnel{
				Type:   "vxlan",
				VNI:    mixedNAT64VXLANVNI,
				Local:  netip.MustParseAddr("10.0.0.2"),
				Remote: netip.MustParseAddr("10.0.0.1"),
				Port:   mixedNAT64VXLANPort,
			},
			MAC: pfVXLANPeerMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix(mixedNAT64VXLANClientV4 + "/24"),
				netip.MustParsePrefix(mixedNAT64VXLANClientV6 + "/64"),
			},
			LoopbackAddrs: nil,
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix(mixedNAT64VXLANSpeedV6 + "/128"),
					Via: netip.MustParseAddr(mixedNAT64VXLANGatewayV6),
				},
			},
			Neighbors: []runner.HostNeighbor{
				{
					IP:  netip.MustParseAddr("10.10.0.1"),
					MAC: pfVXLANGatewayMAC,
				},
				{
					IP:  netip.MustParseAddr(mixedNAT64VXLANGatewayV6),
					MAC: pfVXLANGatewayMAC,
				},
			},
		},
	)

	return ports
}

func mixedNAT64ThroughputSpec() *runner.ThroughputSpec {
	directTCP := runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        mixedNAT64SpeedDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        ispANamespace,
		ServerBind:      mixedNAT64DirectSpeedV4,
		ClientNS:        probeNamespace,
		ClientBind:      mixedNAT64PrimaryClientV6,
		TargetAddr:      mixedNAT64DirectSpeedV6,
		Port:            mixedNAT64PortTCPUpload,
		MTUPortStride:   mixedNAT64MTUPortStride,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPA,
		Phases:          nil,
	}

	directUDP := directTCP
	directUDP.Protocol = protocolNameUDP
	directUDP.ParallelStreams = speedParallelUDP
	directUDP.Bitrate = udpUncappedBit

	vxlanTCP := runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        mixedNAT64SpeedDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        ispBNamespace,
		ServerBind:      mixedNAT64VXLANSpeedV4,
		ClientNS:        probeNamespace,
		ClientBind:      mixedNAT64VXLANClientV6,
		TargetAddr:      mixedNAT64VXLANSpeedV6,
		Port:            mixedNAT64PortVXLTCPUpload,
		MTUPortStride:   mixedNAT64MTUPortStride,
		UploadLink:      table0VXLANLink,
		DownloadLink:    linkISPB,
		Phases:          nil,
	}

	vxlanUDP := vxlanTCP
	vxlanUDP.Protocol = protocolNameUDP
	vxlanUDP.ParallelStreams = speedParallelUDP
	vxlanUDP.Bitrate = udpUncappedBit

	spec := directTCP
	spec.Phases = make([]runner.ThroughputPhase, 0, mixedNAT64ThroughputPhases)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"tcp",
			mixedNAT64PortTCPUpload,
			mixedNAT64PortTCPDownload,
			mixedNAT64PortTCPBidir,
			0,
			nil,
		)...,
	)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"udp",
			mixedNAT64PortUDPUpload,
			mixedNAT64PortUDPDownload,
			mixedNAT64PortUDPBidir,
			mixedNAT64DirectUDPMTOMin,
			&directUDP,
		)...,
	)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"vxlan-tcp",
			mixedNAT64PortVXLTCPUpload,
			mixedNAT64PortVXLTCPDown,
			mixedNAT64PortVXLTCPBidir,
			0,
			&vxlanTCP,
		)...,
	)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"vxlan-udp",
			mixedNAT64PortVXLUDPUpload,
			mixedNAT64PortVXLUDPDown,
			mixedNAT64PortVXLUDPBidir,
			mixedNAT64VXLANUDPMTUMinus,
			&vxlanUDP,
		)...,
	)
	spec.Phases = append(spec.Phases, mixedNAT64GSOPhases(directUDP, vxlanUDP)...)

	return &spec
}

func mixedNAT64GSOPhases(
	directUDP runner.ThroughputSpec,
	vxlanUDP runner.ThroughputSpec,
) []runner.ThroughputPhase {
	directUDPGSO := directUDP
	directUDPGSO.ParallelStreams = 0

	vxlanUDPGSO := vxlanUDP
	vxlanUDPGSO.ParallelStreams = 0

	return []runner.ThroughputPhase{
		{
			Name:            "udp-gso-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            mixedNAT64PortUDPGSO,
			PayloadBytes:    0,
			PayloadMTUMinus: mixedNAT64DirectUDPMTOMin,
			Spec:            &directUDPGSO,
			Driver:          runner.UDPGSOThroughputDriver{},
		},
		{
			Name:            "vxlan-udp-gso-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            mixedNAT64PortVXLUDPGSO,
			PayloadBytes:    0,
			PayloadMTUMinus: mixedNAT64VXLANUDPMTUMinus,
			Spec:            &vxlanUDPGSO,
			Driver:          runner.UDPGSOThroughputDriver{},
		},
	}
}

func mixedNAT64DirectionPhases(
	prefix string,
	uploadPort int,
	downloadPort int,
	bidirPort int,
	payloadMTUMinus int,
	override *runner.ThroughputSpec,
) []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            prefix + "-" + phaseNameUpload,
			Bidirectional:   false,
			Reverse:         false,
			Port:            uploadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: payloadMTUMinus,
			Spec:            override,
			Driver:          nil,
		},
		{
			Name:            prefix + "-" + phaseNameDownload,
			Bidirectional:   false,
			Reverse:         true,
			Port:            downloadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: payloadMTUMinus,
			Spec:            override,
			Driver:          nil,
		},
		{
			Name:            prefix + "-" + phaseNameBidirectional,
			Bidirectional:   true,
			Reverse:         false,
			Port:            bidirPort,
			PayloadBytes:    0,
			PayloadMTUMinus: payloadMTUMinus,
			Spec:            override,
			Driver:          nil,
		},
	}
}

func newMixedNAT64Action(
	spec mixedNAT64Spec,
) func(ctx context.Context, host runner.Host, gatewayClient runner.Gateway) error {
	var passCounter atomic.Uint64

	return func(ctx context.Context, host runner.Host, gatewayClient runner.Gateway) error {
		passSlot := (passCounter.Add(1) - 1) % mixedNAT64MaxPassSlots
		passOffset := uint16(passSlot) * mixedNAT64PassPortStride
		deps := mixedNAT64Deps{
			traffic: host,
			config:  gatewayClient,
			health: liveMixedNAT64HealthAdapter{
				host:          host,
				gatewayClient: gatewayClient,
			},
		}

		return runMixedNAT64Workflow(ctx, spec, deps, passOffset)
	}
}

func runMixedNAT64Workflow(
	ctx context.Context,
	spec mixedNAT64Spec,
	deps mixedNAT64Deps,
	passOffset uint16,
) error {
	if err := verifyNAT64InvalidConfigs(ctx, deps.config, spec.invalidVariants); err != nil {
		return err
	}

	if err := deps.health.WaitProviderHealth(ctx, true); err != nil {
		slog.Error("initial provider health check failed", "test", spec.id, "err", err)

		return fmt.Errorf("wait initial provider health: %w", err)
	}

	if err := runMixedNativeChecks(ctx, deps.traffic, passOffset); err != nil {
		return err
	}

	if err := runMixedNAT64SteadyChecks(ctx, deps.traffic, spec, passOffset); err != nil {
		return err
	}

	return runMixedNAT64FailoverChecks(ctx, deps.traffic, deps.health, spec, passOffset)
}

func verifyNAT64InvalidConfigs(
	ctx context.Context,
	configPort mixedNAT64ConfigPort,
	variants []nat64InvalidVariant,
) error {
	for _, variant := range variants {
		out, err := configPort.CheckNetwork(ctx, variant.payload)
		if err == nil {
			slog.Error(
				"invalid NAT64 config accepted by check-network",
				"variant",
				variant.name,
				"output",
				out,
				"err",
				errMixedNAT64InvalidAccepted,
			)

			return fmt.Errorf("%w: %s", errMixedNAT64InvalidAccepted, variant.name)
		}
	}

	return nil
}

func runMixedNativeChecks(
	ctx context.Context,
	traffic mixedNAT64TrafficPort,
	passOffset uint16,
) error {
	v4Report, err := traffic.RunColdTCP(
		ctx,
		runner.ColdTCPSpec{
			SendNS: probeNamespace,
			SrcIP:  netip.MustParseAddr("10.0.0.2"),
			Dst: netip.AddrPortFrom(
				netip.MustParseAddr(mixedNAT64TargetV4),
				mixedNAT64DstNativeV4TCP+passOffset,
			),
			ListenAddr:   netip.AddrPort{},
			BaseSrcPort:  mixedNAT64BaseNativeV4Port + passOffset,
			Sessions:     mixedNAT64TCPSessions,
			Concurrency:  mixedNAT64TCPConcurrency,
			DialTimeout:  mixedNAT64TCPTimeout,
			PayloadBytes: mixedNAT64TCPPayloadBytes,
			Targets: []runner.ColdTCPTarget{
				{Namespace: ispANamespace, ExpectedSrcIP: netip.MustParseAddr(mixedNAT64ISPAWANV4)},
				{Namespace: ispBNamespace, ExpectedSrcIP: netip.MustParseAddr(mixedNAT64ISPBWANV4)},
			},
		},
	)
	if err != nil {
		slog.Error("native IPv4 mixed TCP check failed", "err", err)

		return fmt.Errorf("%w (native ipv4): %w", errMixedNAT64TCPFailed, err)
	}

	if err := checkMixedTCPReport("native-ipv4", v4Report); err != nil {
		return err
	}

	innerV6 := netip.MustParseAddr(mixedNAT64PrimaryClientV6)
	inPfx := netip.MustParseAddr("fd00:10::")
	v6Report, err := traffic.RunColdTCP(
		ctx,
		runner.ColdTCPSpec{
			SendNS: probeNamespace,
			SrcIP:  innerV6,
			Dst: netip.AddrPortFrom(
				netip.MustParseAddr(mixedNAT64NativeTargetV6),
				mixedNAT64DstNativeV6TCP+passOffset,
			),
			ListenAddr:   netip.AddrPort{},
			BaseSrcPort:  mixedNAT64BaseNativeV6Port + passOffset,
			Sessions:     mixedNAT64TCPSessions,
			Concurrency:  mixedNAT64TCPConcurrency,
			DialTimeout:  mixedNAT64TCPTimeout,
			PayloadBytes: mixedNAT64TCPPayloadBytes,
			Targets: []runner.ColdTCPTarget{
				{
					Namespace: ispANamespace,
					ExpectedSrcIP: translateNPTv648(
						innerV6,
						inPfx,
						netip.MustParseAddr("2001:db8:10::"),
					),
				},
				{
					Namespace: ispBNamespace,
					ExpectedSrcIP: translateNPTv648(
						innerV6,
						inPfx,
						netip.MustParseAddr("2001:db8:11::"),
					),
				},
			},
		},
	)
	if err != nil {
		slog.Error("native IPv6 mixed TCP check failed", "err", err)

		return fmt.Errorf("%w (native ipv6): %w", errMixedNAT64TCPFailed, err)
	}

	if err := checkMixedTCPReport("native-ipv6", v6Report); err != nil {
		return err
	}

	return runMixedNativeV4UDPCheck(ctx, traffic, passOffset)
}

func runMixedNativeV4UDPCheck(
	ctx context.Context,
	traffic mixedNAT64TrafficPort,
	passOffset uint16,
) error {
	v4UDP, err := traffic.RunUDPEchoBurst(
		ctx,
		runner.UDPEchoBurstSpec{
			SendNS:      probeNamespace,
			RecvNS:      ispANamespace,
			ExtraRecvNS: []string{ispBNamespace},
			SrcIP:       netip.MustParseAddr("10.0.0.2"),
			Dst: netip.AddrPortFrom(
				netip.MustParseAddr(mixedNAT64TargetV4),
				mixedNAT64DstNativeV4UDP+passOffset,
			),
			ListenAddr:   netip.AddrPort{},
			BaseSrcPort:  mixedNAT64BaseNativeUDP + passOffset,
			MaxSrcPort:   mixedNAT64MaxNativeUDP + passOffset,
			Duration:     mixedNAT64UDPDuration,
			Concurrency:  mixedNAT64UDPConcurrency,
			ReplyTimeout: mixedNAT64UDPReplyTimeout,
		},
	)
	if err != nil {
		slog.Error("native IPv4 mixed UDP check failed", "err", err)

		return fmt.Errorf("%w (native ipv4 udp): %w", errMixedNAT64UDPFailed, err)
	}

	return checkMixedUDPReport("native-ipv4-udp", v4UDP)
}

func runMixedNAT64SteadyChecks(
	ctx context.Context,
	traffic mixedNAT64TrafficPort,
	spec mixedNAT64Spec,
	passOffset uint16,
) error {
	dstV6 := netip.MustParseAddr(mixedNAT64TargetV6)
	listenV4 := netip.MustParseAddr(mixedNAT64TargetV4)

	for idx, clientV6 := range spec.clientV6s {
		clientOffset := uint16(idx) * mixedNAT64ClientPortStride
		tcpPort := mixedNAT64DstNAT64TCP + passOffset + uint16(idx)
		tcpRep, err := traffic.RunColdTCP(
			ctx,
			runner.ColdTCPSpec{
				SendNS:       probeNamespace,
				SrcIP:        clientV6,
				Dst:          netip.AddrPortFrom(dstV6, tcpPort),
				ListenAddr:   netip.AddrPortFrom(listenV4, tcpPort),
				BaseSrcPort:  mixedNAT64BaseNAT64TCPPort + passOffset + clientOffset,
				Sessions:     mixedNAT64TCPSessions,
				Concurrency:  mixedNAT64TCPConcurrency,
				DialTimeout:  mixedNAT64TCPTimeout,
				PayloadBytes: mixedNAT64TCPPayloadBytes,
				Targets: []runner.ColdTCPTarget{
					{Namespace: ispANamespace, ExpectedSrcIP: spec.expectedISPAv4},
					{Namespace: ispBNamespace, ExpectedSrcIP: spec.expectedISPBv4},
				},
			},
		)
		if err != nil {
			slog.Error("NAT64 TCP check failed", "client", clientV6, "err", err)

			return fmt.Errorf("%w (nat64 tcp %s): %w", errMixedNAT64TCPFailed, clientV6, err)
		}

		if err := checkMixedTCPReport("nat64-tcp-"+clientV6.String(), tcpRep); err != nil {
			return err
		}

		udpPort := mixedNAT64DstNAT64UDP + passOffset + uint16(idx)
		udpRep, err := traffic.RunUDPEchoBurst(
			ctx,
			runner.UDPEchoBurstSpec{
				SendNS:       probeNamespace,
				RecvNS:       ispANamespace,
				ExtraRecvNS:  []string{ispBNamespace},
				SrcIP:        clientV6,
				Dst:          netip.AddrPortFrom(dstV6, udpPort),
				ListenAddr:   netip.AddrPortFrom(listenV4, udpPort),
				BaseSrcPort:  mixedNAT64BaseNAT64UDPPort + passOffset,
				MaxSrcPort:   mixedNAT64MaxNAT64UDPPort + passOffset,
				Duration:     mixedNAT64UDPDuration,
				Concurrency:  mixedNAT64UDPConcurrency,
				ReplyTimeout: mixedNAT64UDPReplyTimeout,
			},
		)
		if err != nil {
			slog.Error("NAT64 UDP echo check failed", "client", clientV6, "err", err)

			return fmt.Errorf("%w (nat64 udp %s): %w", errMixedNAT64UDPFailed, clientV6, err)
		}

		if err := checkMixedUDPReport("nat64-udp-"+clientV6.String(), udpRep); err != nil {
			return err
		}
	}

	return nil
}

func runMixedNAT64FailoverChecks(
	ctx context.Context,
	traffic mixedNAT64TrafficPort,
	health mixedNAT64HealthPort,
	spec mixedNAT64Spec,
	passOffset uint16,
) error {
	if err := health.SetISPAHealthy(ctx, false); err != nil {
		return fmt.Errorf("disable isp-a health targets: %w", err)
	}

	restoreNeeded := true
	defer func() {
		if !restoreNeeded {
			return
		}

		if restoreErr := health.SetISPAHealthy(
			context.WithoutCancel(ctx),
			true,
		); restoreErr != nil {
			slog.Error("deferred restore of isp-a health targets failed", "err", restoreErr)
		}
	}()

	if err := health.WaitProviderHealth(ctx, false); err != nil {
		return fmt.Errorf("wait isp-a unhealthy: %w", err)
	}

	if err := health.WaitSettle(ctx, multiISPReconcileSettle); err != nil {
		return fmt.Errorf("wait failover reconcile settle: %w", err)
	}

	if err := runMixedNAT64FailoverTraffic(ctx, traffic, spec, passOffset); err != nil {
		return err
	}

	if err := health.SetISPAHealthy(ctx, true); err != nil {
		return fmt.Errorf("restore isp-a health targets: %w", err)
	}

	restoreNeeded = false

	if err := health.WaitProviderHealth(ctx, true); err != nil {
		return fmt.Errorf("wait isp-a recovered: %w", err)
	}

	return nil
}

func runMixedNAT64FailoverTraffic(
	ctx context.Context,
	traffic mixedNAT64TrafficPort,
	spec mixedNAT64Spec,
	passOffset uint16,
) error {
	clientV6 := spec.clientV6s[0]
	dstV6 := netip.MustParseAddr(mixedNAT64TargetV6)
	listenV4 := netip.MustParseAddr(mixedNAT64TargetV4)
	failTCPPort := mixedNAT64DstFailoverTCP + passOffset

	tcpRep, err := traffic.RunColdTCP(
		ctx,
		runner.ColdTCPSpec{
			SendNS:       probeNamespace,
			SrcIP:        clientV6,
			Dst:          netip.AddrPortFrom(dstV6, failTCPPort),
			ListenAddr:   netip.AddrPortFrom(listenV4, failTCPPort),
			BaseSrcPort:  mixedNAT64BaseNAT64TCPPort + passOffset + mixedNAT64FailoverPortBase,
			Sessions:     mixedNAT64TCPSessions,
			Concurrency:  mixedNAT64TCPConcurrency,
			DialTimeout:  mixedNAT64TCPTimeout,
			PayloadBytes: mixedNAT64TCPPayloadBytes,
			Targets: []runner.ColdTCPTarget{
				{Namespace: ispANamespace, ExpectedSrcIP: spec.expectedISPAv4},
				{Namespace: ispBNamespace, ExpectedSrcIP: spec.expectedISPBv4},
			},
		},
	)
	if err != nil {
		slog.Error("NAT64 failover TCP check failed", "err", err)

		return fmt.Errorf("%w (nat64 failover tcp): %w", errMixedNAT64TCPFailed, err)
	}

	if err := checkMixedTCPReport("nat64-failover-tcp", tcpRep); err != nil {
		return err
	}

	failUDPPort := mixedNAT64DstFailoverUDP + passOffset
	udpRep, err := traffic.RunUDPEchoBurst(
		ctx,
		runner.UDPEchoBurstSpec{
			SendNS:       probeNamespace,
			RecvNS:       ispBNamespace,
			ExtraRecvNS:  nil,
			SrcIP:        clientV6,
			Dst:          netip.AddrPortFrom(dstV6, failUDPPort),
			ListenAddr:   netip.AddrPortFrom(listenV4, failUDPPort),
			BaseSrcPort:  mixedNAT64BaseNAT64UDPPort + passOffset,
			MaxSrcPort:   mixedNAT64MaxNAT64UDPPort + passOffset,
			Duration:     mixedNAT64UDPDuration,
			Concurrency:  mixedNAT64UDPConcurrency,
			ReplyTimeout: mixedNAT64UDPReplyTimeout,
		},
	)
	if err != nil {
		slog.Error("NAT64 failover UDP check failed", "err", err)

		return fmt.Errorf("%w (nat64 failover udp): %w", errMixedNAT64UDPFailed, err)
	}

	if err := checkMixedUDPReport("nat64-failover-udp", udpRep); err != nil {
		return err
	}

	return nil
}

func checkMixedTCPReport(label string, rep runner.ColdTCPReport) error {
	if rep.Succeeded != rep.Attempted || rep.Succeeded == 0 ||
		rep.Failed > 0 || rep.ResetErrors > 0 || rep.WrongSrcIP > 0 {
		slog.Error(
			"mixed NAT64 TCP report failed",
			"label",
			label,
			"attempted",
			rep.Attempted,
			"succeeded",
			rep.Succeeded,
			"failed",
			rep.Failed,
			"resets",
			rep.ResetErrors,
			"wrong_src_ip",
			rep.WrongSrcIP,
			"err",
			errMixedNAT64TCPFailed,
		)

		return fmt.Errorf(
			"%w (%s): attempted=%d succeeded=%d failed=%d resets=%d wrong_src=%d",
			errMixedNAT64TCPFailed,
			label,
			rep.Attempted,
			rep.Succeeded,
			rep.Failed,
			rep.ResetErrors,
			rep.WrongSrcIP,
		)
	}

	return nil
}

func checkMixedUDPReport(label string, rep runner.UDPEchoBurstReport) error {
	if rep.Replied == 0 || rep.TimedOut > 0 {
		slog.Error(
			"mixed NAT64 UDP report failed",
			"label",
			label,
			"attempted",
			rep.Attempted,
			"replied",
			rep.Replied,
			"timed_out",
			rep.TimedOut,
			"err",
			errMixedNAT64UDPFailed,
		)

		return fmt.Errorf(
			"%w (%s): attempted=%d replied=%d timed_out=%d",
			errMixedNAT64UDPFailed,
			label,
			rep.Attempted,
			rep.Replied,
			rep.TimedOut,
		)
	}

	return nil
}
