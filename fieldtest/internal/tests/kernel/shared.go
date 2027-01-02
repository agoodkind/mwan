// Package kernel declares Linux kernel dataplane
// fieldtest scenarios covering nftables, policy
// routing, NAT44, and NPTv6 on physical ports.
//
// Example:
//
//	DualStackTCPUDPSpeed returns the
//	kernel-dual-stack-tcp-udp-speed scenario with
//	embedded kernel network.json and uncapped
//	throughput phases.
package kernel

import (
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/base_config.toml
var baseConfigTOML []byte

//go:embed configs/base_bird.conf
var baseBIRDConf []byte

//go:embed configs/single_isp_network.json
var singleISPNetworkJSON []byte

//go:embed configs/multi_isp_network.json
var multiISPNetworkJSON []byte

const (
	probeNamespace     = "probe"
	ispNamespace       = "isp"
	ispParentNamespace = "isp-parent"
	ispANamespace      = "isp-a"
	ispBNamespace      = "isp-b"

	linkProbeNIC = "nic0"
	linkISPNIC   = "nic1"
	linkISPA     = "nic1.101"
	linkISPB     = "nic1.102"

	vlanISPA = 101
	vlanISPB = 102

	probeDefaultMAC = "00:00:5e:00:53:25"

	defaultRatePPS  = 1000
	defaultSendTTL  = 64
	routedExpectTTL = 63

	mtu1500 = 1500
	mtu1600 = 1600

	protocolTCP = "tcp"
	protocolUDP = "udp"

	uncappedUDPRate   = "0"
	parallelStreams16 = 16

	throughputPhaseDuration = 10 * time.Second
	sustainedDuration       = 60 * time.Second
	mtuPortStride           = 20
	udpOverheadV4           = 40
	udpOverheadV6           = 60

	healthPollTimeout = 45 * time.Second
	healthPollTick    = 500 * time.Millisecond
	reconcileSettle   = 1500 * time.Millisecond
	phaseStreamWindow = 2 * time.Second

	probeV4Addr    = "10.0.0.2"
	probeV6Addr    = "fd00:10::2"
	ispAV4NATAddr  = "203.0.113.10"
	ispBV4NATAddr  = "198.51.101.10"
	ispAV4Target   = "198.51.100.2"
	ispBV4Target   = "198.51.102.2"
	sharedV4Target = "198.51.103.2"
	ispAV6Target   = "2001:db8:20::2"
	ispBV6Target   = "2001:db8:21::2"
	sharedV6Target = "2001:db8:22::2"

	innerV6Prefix48 = "fd00:10::"
	ispAV6Prefix48  = "2001:db8:10::"
	ispBV6Prefix48  = "2001:db8:11::"

	portOffsetTCPUpload   = 0
	portOffsetTCPDownload = 1
	portOffsetTCPBidir    = 2
	portOffsetUDPUpload   = 3
	portOffsetUDPDownload = 4
	portOffsetUDPBidir    = 5
	portOffsetUDPGSO      = 6
	portOffsetSustained   = 7
	portOffsetV6TCPBidir  = 8
	portOffsetV6UDPBidir  = 9
)

var (
	errHealthTimeout = errors.New("provider health did not converge")
	errPhaseEmpty    = errors.New("phase stream received zero packets")
	errPhaseFailed   = errors.New("phase stream had loss or header mismatch")

	ispAHealthV4 = netip.MustParsePrefix("198.51.100.2/32")
	ispAHealthV6 = netip.MustParsePrefix("2001:db8:20::2/128")
)

type dualStackStreamSpec struct {
	namePrefix    string
	sendNS        string
	recvNS        string
	probeV4       netip.Addr
	translatedV4  netip.Addr
	ispV4         netip.Addr
	innerV6       netip.Addr
	innerV6Prefix netip.Addr
	outerV6Prefix netip.Addr
	ispV6         netip.Addr
	portProbeV4   uint16
	portISPV4     uint16
	portProbeV6   uint16
	portISPV6     uint16
	portProbeV6In uint16
	portISPV6In   uint16
}

type kernelTestSpec struct {
	id                  string
	summary             string
	networkJSON         []byte
	configTOML          []byte
	birdConf            []byte
	ports               []runner.HostPort
	dhcpv4              *runner.DHCPv4ServerSpec
	dhcpv6              *runner.DHCPv6ServerSpec
	streams             []runner.Stream
	throughput          *runner.ThroughputSpec
	action              func(ctx context.Context, host runner.Host, gw runner.Gateway) error
	actionBeforeTraffic bool
	actionCleanup       func(ctx context.Context, host runner.Host, gw runner.Gateway) error
	watchAfterAction    bool
}

func newKernelTest(spec kernelTestSpec) runner.Test {
	configTOML := spec.configTOML
	if len(configTOML) == 0 {
		configTOML = baseConfigTOML
	}

	birdConf := spec.birdConf
	if len(birdConf) == 0 {
		birdConf = baseBIRDConf
	}

	return runner.Test{
		ID:          spec.id,
		Summary:     spec.summary,
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: spec.networkJSON,
			ConfigTOML:  configTOML,
		},
		Ports:        spec.ports,
		BIRDConfig:   birdConf,
		DHCPv4Server: spec.dhcpv4,
		DHCPv6Server: spec.dhcpv6,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtu1500, mtu1600},
		Streams:                  spec.streams,
		Throughput:               spec.throughput,
		Offload:                  nil,
		Action:                   spec.action,
		ActionBeforeTraffic:      spec.actionBeforeTraffic,
		ActionCleanup:            spec.actionCleanup,
		WatchAfterAction:         spec.watchAfterAction,
	}
}

func singleISPPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        probeDefaultMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:  ispNamespace,
			Link:       linkISPNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.1/24"),
				netip.MustParsePrefix("2001:db8:30::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.2/32"),
				netip.MustParsePrefix("2001:db8:20::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:10::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			},
			Neighbors: nil,
		},
	}
}

func multiISPPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        probeDefaultMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:     ispParentNamespace,
			Link:          linkISPNIC,
			ParentLink:    "",
			VLANID:        0,
			Tunnel:        nil,
			MAC:           "",
			Addrs:         nil,
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:  ispANamespace,
			Link:       linkISPA,
			ParentLink: linkISPNIC,
			VLANID:     vlanISPA,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.1/24"),
				netip.MustParsePrefix("2001:db8:30::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.2/32"),
				netip.MustParsePrefix("2001:db8:20::2/128"),
				netip.MustParsePrefix("198.51.103.2/32"),
				netip.MustParsePrefix("2001:db8:22::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:10::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			},
			Neighbors: nil,
		},
		{
			Namespace:  ispBNamespace,
			Link:       linkISPB,
			ParentLink: linkISPNIC,
			VLANID:     vlanISPB,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.101.1/24"),
				netip.MustParsePrefix("2001:db8:31::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.102.2/32"),
				netip.MustParsePrefix("2001:db8:21::2/128"),
				netip.MustParsePrefix("198.51.103.2/32"),
				netip.MustParsePrefix("2001:db8:22::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:11::/48"),
					Via: netip.MustParseAddr("2001:db8:31::1"),
				},
			},
			Neighbors: nil,
		},
	}
}

func udpStream(
	name string,
	sendNS string,
	recvNS string,
	src netip.AddrPort,
	dst netip.AddrPort,
	expectedSrc netip.AddrPort,
	expectedDst netip.AddrPort,
	replyTo string,
) runner.Stream {
	return runner.Stream{
		Name:   name,
		SendNS: sendNS,
		RecvNS: recvNS,
		Packet: runner.Packet{
			Src:  src,
			Dst:  dst,
			TTL:  defaultSendTTL,
			DSCP: 0,
		},
		Expected: runner.Packet{
			Src:  expectedSrc,
			Dst:  expectedDst,
			TTL:  routedExpectTTL,
			DSCP: 0,
		},
		RatePPS:         defaultRatePPS,
		ReplyTo:         replyTo,
		PayloadMTUMinus: 0,
	}
}

func dualStackStreams(spec dualStackStreamSpec) []runner.Stream {
	translatedV6 := translateNPTv648(spec.innerV6, spec.innerV6Prefix, spec.outerV6Prefix)
	v4OutName := spec.namePrefix + "ipv4-out"

	return []runner.Stream{
		udpStream(
			v4OutName,
			spec.sendNS,
			spec.recvNS,
			netip.AddrPortFrom(spec.probeV4, spec.portProbeV4),
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			netip.AddrPortFrom(spec.translatedV4, 0),
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			"",
		),
		udpStream(
			spec.namePrefix+"ipv4-reply",
			spec.recvNS,
			spec.sendNS,
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			netip.AddrPortFrom(spec.translatedV4, 0),
			netip.AddrPortFrom(spec.ispV4, spec.portISPV4),
			netip.AddrPortFrom(spec.probeV4, spec.portProbeV4),
			v4OutName,
		),
		udpStream(
			spec.namePrefix+"ipv6-out",
			spec.sendNS,
			spec.recvNS,
			netip.AddrPortFrom(spec.innerV6, spec.portProbeV6),
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6),
			netip.AddrPortFrom(translatedV6, spec.portProbeV6),
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6),
			"",
		),
		udpStream(
			spec.namePrefix+"ipv6-in",
			spec.recvNS,
			spec.sendNS,
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6In),
			netip.AddrPortFrom(translatedV6, spec.portProbeV6In),
			netip.AddrPortFrom(spec.ispV6, spec.portISPV6In),
			netip.AddrPortFrom(spec.innerV6, spec.portProbeV6In),
			"",
		),
	}
}

func baseThroughputSpec(
	protocol string,
	bidirectional bool,
	parallel int,
	duration time.Duration,
	bitrate string,
	serverNS string,
	downloadLink string,
	target string,
	port int,
) runner.ThroughputSpec {
	return runner.ThroughputSpec{
		Protocol:        protocol,
		Bidirectional:   bidirectional,
		Reverse:         false,
		ParallelStreams: parallel,
		Duration:        duration,
		Bitrate:         bitrate,
		PayloadBytes:    0,
		ServerNS:        serverNS,
		ServerBind:      target,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      target,
		Port:            port,
		MTUPortStride:   mtuPortStride,
		UploadLink:      linkProbeNIC,
		DownloadLink:    downloadLink,
		Phases:          nil,
	}
}

func throughputPhase(
	name string,
	bidirectional bool,
	reverse bool,
	port int,
	overhead int,
	spec *runner.ThroughputSpec,
	driver runner.ThroughputDriver,
) runner.ThroughputPhase {
	return runner.ThroughputPhase{
		Name:            name,
		Bidirectional:   bidirectional,
		Reverse:         reverse,
		Port:            port,
		PayloadBytes:    0,
		PayloadMTUMinus: overhead,
		Spec:            spec,
		Driver:          driver,
	}
}

func dualStackThroughput(
	serverNS string,
	downloadLink string,
	targetV4 string,
	targetV6 string,
	basePort int,
) *runner.ThroughputSpec {
	udpBase := baseThroughputSpec(
		protocolUDP,
		false,
		parallelStreams16,
		throughputPhaseDuration,
		uncappedUDPRate,
		serverNS,
		downloadLink,
		targetV4,
		basePort+portOffsetUDPUpload,
	)
	udpGSO := baseThroughputSpec(
		protocolUDP,
		true,
		0,
		throughputPhaseDuration,
		uncappedUDPRate,
		serverNS,
		downloadLink,
		targetV4,
		basePort+portOffsetUDPGSO,
	)
	sustainedTCP := baseThroughputSpec(
		protocolTCP,
		true,
		parallelStreams16,
		sustainedDuration,
		"",
		serverNS,
		downloadLink,
		targetV4,
		basePort+portOffsetSustained,
	)
	v6TCP := baseThroughputSpec(
		protocolTCP,
		true,
		parallelStreams16,
		throughputPhaseDuration,
		"",
		serverNS,
		downloadLink,
		targetV6,
		basePort+portOffsetV6TCPBidir,
	)
	v6UDP := baseThroughputSpec(
		protocolUDP,
		true,
		parallelStreams16,
		throughputPhaseDuration,
		uncappedUDPRate,
		serverNS,
		downloadLink,
		targetV6,
		basePort+portOffsetV6UDPBidir,
	)

	root := baseThroughputSpec(
		protocolTCP,
		false,
		parallelStreams16,
		throughputPhaseDuration,
		"",
		serverNS,
		downloadLink,
		targetV4,
		basePort+portOffsetTCPUpload,
	)
	root.Phases = dualStackThroughputPhases(
		basePort,
		&udpBase,
		&udpGSO,
		&sustainedTCP,
		&v6TCP,
		&v6UDP,
	)

	return &root
}

func dualStackThroughputPhases(
	basePort int,
	udpBase *runner.ThroughputSpec,
	udpGSO *runner.ThroughputSpec,
	sustainedTCP *runner.ThroughputSpec,
	v6TCP *runner.ThroughputSpec,
	v6UDP *runner.ThroughputSpec,
) []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		throughputPhase("ipv4-tcp-upload", false, false, basePort+portOffsetTCPUpload, 0, nil, nil),
		throughputPhase(
			"ipv4-tcp-download",
			false,
			true,
			basePort+portOffsetTCPDownload,
			0,
			nil,
			nil,
		),
		throughputPhase(
			"ipv4-tcp-bidirectional",
			true,
			false,
			basePort+portOffsetTCPBidir,
			0,
			nil,
			nil,
		),
		throughputPhase(
			"ipv4-udp-upload",
			false,
			false,
			basePort+portOffsetUDPUpload,
			udpOverheadV4,
			udpBase,
			nil,
		),
		throughputPhase(
			"ipv4-udp-download",
			false,
			true,
			basePort+portOffsetUDPDownload,
			udpOverheadV4,
			udpBase,
			nil,
		),
		throughputPhase(
			"ipv4-udp-bidirectional",
			true,
			false,
			basePort+portOffsetUDPBidir,
			udpOverheadV4,
			udpBase,
			nil,
		),
		throughputPhase(
			"ipv4-udp-gso-bidirectional",
			true,
			false,
			basePort+portOffsetUDPGSO,
			udpOverheadV4,
			udpGSO,
			runner.UDPGSOThroughputDriver{},
		),
		throughputPhase(
			"ipv6-tcp-bidirectional",
			true,
			false,
			basePort+portOffsetV6TCPBidir,
			0,
			v6TCP,
			nil,
		),
		throughputPhase(
			"ipv6-udp-bidirectional",
			true,
			false,
			basePort+portOffsetV6UDPBidir,
			udpOverheadV6,
			v6UDP,
			nil,
		),
		throughputPhase(
			"sustained-60s-tcp-bidirectional",
			true,
			false,
			basePort+portOffsetSustained,
			0,
			sustainedTCP,
			nil,
		),
	}
}

func translateNPTv648(
	inner netip.Addr,
	innerPrefix netip.Addr,
	outerPrefix netip.Addr,
) netip.Addr {
	inBytes := inner.As16()
	inPfx := innerPrefix.As16()
	outPfx := outerPrefix.As16()

	inSum := onesCompAdd(
		onesCompAdd(binary.BigEndian.Uint16(inPfx[0:2]), binary.BigEndian.Uint16(inPfx[2:4])),
		binary.BigEndian.Uint16(inPfx[4:6]),
	)
	outSum := onesCompAdd(
		onesCompAdd(binary.BigEndian.Uint16(outPfx[0:2]), binary.BigEndian.Uint16(outPfx[2:4])),
		binary.BigEndian.Uint16(outPfx[4:6]),
	)
	adj := onesCompAdd(inSum, ^outSum)

	var out [16]byte
	copy(out[0:6], outPfx[0:6])
	copy(out[6:16], inBytes[6:16])

	const onesCompNegZero uint16 = 0xffff

	adjusted := onesCompAdd(binary.BigEndian.Uint16(inBytes[6:8]), adj)
	if adjusted == onesCompNegZero {
		adjusted = 0
	}

	binary.BigEndian.PutUint16(out[6:8], adjusted)

	return netip.AddrFrom16(out)
}

func onesCompAdd(left uint16, right uint16) uint16 {
	sum := left + right
	if sum < left {
		sum++
	}

	return sum
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		slog.Error("wait canceled", "err", ctx.Err())

		return fmt.Errorf("wait canceled: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

func setISPAFamilyHealth(
	ctx context.Context,
	host runner.Host,
	target netip.Prefix,
	present bool,
) error {
	if err := host.SetLoopbackAddr(ctx, ispANamespace, target, present); err != nil {
		slog.Error(
			"update isp-a health target failed",
			"addr",
			target,
			"present",
			present,
			"err",
			err,
		)

		return fmt.Errorf("set isp-a health target %s present=%t: %w", target, present, err)
	}

	return nil
}

func setISPAHealth(ctx context.Context, host runner.Host, present bool) error {
	if err := setISPAFamilyHealth(ctx, host, ispAHealthV4, present); err != nil {
		return err
	}

	return setISPAFamilyHealth(ctx, host, ispAHealthV6, present)
}

func waitProviderFamilyHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantISPAV4 bool,
	wantISPAV6 bool,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, healthPollTimeout)
	defer cancel()

	ticker := time.NewTicker(healthPollTick)
	defer ticker.Stop()

	for {
		statuses, err := gatewayClient.ProviderStatuses(waitCtx)
		if err == nil && providersMatchHealth(statuses, wantISPAV4, wantISPAV6) {
			return nil
		}

		select {
		case <-waitCtx.Done():
			slog.Error(
				"provider health did not converge",
				"want_isp_a_v4",
				wantISPAV4,
				"want_isp_a_v6",
				wantISPAV6,
				"err",
				waitCtx.Err(),
			)

			return fmt.Errorf(
				"%w (isp-a v4=%t v6=%t, isp-b=true): %w",
				errHealthTimeout,
				wantISPAV4,
				wantISPAV6,
				waitCtx.Err(),
			)
		case <-ticker.C:
		}
	}
}

func providersMatchHealth(
	statuses []runner.ProviderStatus,
	wantISPAV4 bool,
	wantISPAV6 bool,
) bool {
	var seenA, seenB bool
	var okA, okB bool

	for _, status := range statuses {
		switch status.Name {
		case ispANamespace:
			seenA = true
			okA = status.IPv4Healthy == wantISPAV4 && status.IPv6Healthy == wantISPAV6
		case ispBNamespace:
			seenB = true
			okB = status.IPv4Healthy && status.IPv6Healthy
		}
	}

	return seenA && seenB && okA && okB
}

func verifyPhaseStreams(
	ctx context.Context,
	host runner.Host,
	streams []runner.Stream,
) error {
	ready := make(chan struct{})
	stop := make(chan struct{})

	type outcome struct {
		reports []runner.StreamReport
		err     error
	}

	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("phase stream worker panicked", "panic", rec, "err", errPhaseFailed)
				done <- outcome{reports: nil, err: errPhaseFailed}
			}
		}()

		reports, err := host.RunStreams(ctx, streams, mtu1500, ready, stop)
		done <- outcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case res := <-done:
		slog.Error("phase streams failed before ready", "err", res.err)

		return fmt.Errorf("phase streams failed before ready: %w", res.err)
	case <-ctx.Done():
		close(stop)
		<-done
		slog.Error("phase streams canceled", "err", ctx.Err())

		return fmt.Errorf("phase streams canceled: %w", ctx.Err())
	}

	if err := sleepWithContext(ctx, phaseStreamWindow); err != nil {
		close(stop)
		<-done

		return err
	}

	close(stop)
	res := <-done
	if res.err != nil {
		slog.Error("phase streams failed", "err", res.err)

		return fmt.Errorf("phase streams: %w", res.err)
	}

	return checkPhaseReports(res.reports)
}

func checkPhaseReports(reports []runner.StreamReport) error {
	for _, rep := range reports {
		if rep.Received == 0 {
			slog.Error(
				"phase stream received zero packets",
				"stream",
				rep.Name,
				"err",
				errPhaseEmpty,
			)

			return fmt.Errorf("%w: %s", errPhaseEmpty, rep.Name)
		}

		if rep.Lost > 0 || rep.SendErrors > 0 ||
			rep.WrongSrc > 0 || rep.WrongDst > 0 || rep.WrongTTL > 0 {
			slog.Error(
				"phase stream verification failed",
				"stream",
				rep.Name,
				"lost",
				rep.Lost,
				"send_errors",
				rep.SendErrors,
				"wrong_src",
				rep.WrongSrc,
				"wrong_dst",
				rep.WrongDst,
				"wrong_ttl",
				rep.WrongTTL,
				"err",
				errPhaseFailed,
			)

			return fmt.Errorf(
				"%w: %s lost=%d send_err=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d",
				errPhaseFailed,
				rep.Name,
				rep.Lost,
				rep.SendErrors,
				rep.WrongSrc,
				rep.WrongDst,
				rep.WrongTTL,
			)
		}
	}

	return nil
}
