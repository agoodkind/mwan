package ovs

// Two-ISP conntrack flush isolation scenario (MWAN-748) verifies that rotating
// isp-a's DHCPv4 lease from 203.0.113.10 to 203.0.113.20 sends an NXT_CT_FLUSH
// scoped to isp-a's old NAT address in conntrack zone 4 without disrupting
// active TCP connections on isp-b in the same conntrack zone.
//
// Example:
//
//	Running ct-flush-two-isp-isolation opens 4 active TCP connections on isp-a
//	and 4 active TCP connections on isp-b in zone 4, rotates isp-a's DHCPv4
//	lease, verifies all 4 isp-a connections fail echo while all 4 isp-b
//	connections keep echoing with zero drops, and verifies new isp-a TCP
//	connections use 203.0.113.20 at MTU 1500 and MTU 1600.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ct_flush_two_isp_isolation_network.json
var ctFlushTwoISPIsolationNetworkJSON []byte

const (
	ctFlushTwoISPIsolationID = "ct-flush-two-isp-isolation"

	ctFlushIsoConns           = 4
	ctFlushIsoPostConns       = 12
	ctFlushIsoPostConcurrency = 4
	ctFlushIsoDialTimeout     = 5 * time.Second
	ctFlushIsoEchoTimeout     = 2 * time.Second
	ctFlushIsoPassPortStride  = 40
	ctFlushIsoPassSrcStride   = 200

	ctFlushIsoISPADstPort   = 48800
	ctFlushIsoISPBDstPort   = 48801
	ctFlushIsoPostDstPort   = 48810
	ctFlushIsoISPABaseSrc   = 23000
	ctFlushIsoISPBBaseSrc   = 23100
	ctFlushIsoStreamISPASrc = 48890
	ctFlushIsoStreamISPADst = 48891
	ctFlushIsoStreamISPBSrc = 48892
	ctFlushIsoStreamISPBDst = 48893
	ctFlushFlowPollInterval = 250 * time.Millisecond
)

var (
	errCTFlushIsoISPBSurvived = errors.New("stale isp-a TCP connection survived NXT_CT_FLUSH")
	errCTFlushIsoISPBDropped  = errors.New("active isp-b TCP connection dropped during isp-a flush")
	errCTFlushIsoPostFailed   = errors.New("post-rotation isp-a TCP churn did not complete cleanly")
	errCTFlushFlowTimeout     = errors.New(
		"OVS OpenFlow zone 4 SNAT rule did not install rotated IPv4 address",
	)
)

type ctFlushIsoTiming struct {
	reconcileSettle time.Duration
	waitTimeout     time.Duration
	pollInterval    time.Duration
	wait            func(ctx context.Context, dur time.Duration) error
}

type ctIsolationSpec struct {
	id            string
	summary       string
	networkJSON   []byte
	ports         []runner.HostPort
	streamPrefix  string
	peerPublicIP  netip.Addr
	peerLabel     string
	peerDropErr   error
	ispADstPort   uint16
	peerDstPort   uint16
	postDstPort   uint16
	ispABaseSrc   uint16
	peerBaseSrc   uint16
	streamISPASrc uint16
	streamISPADst uint16
	streamPeerSrc uint16
	streamPeerDst uint16
}

func defaultCTFlushIsoTiming() ctFlushIsoTiming {
	return ctFlushIsoTiming{
		reconcileSettle: leaseChangeReconcileSettle,
		waitTimeout:     leaseChangeWaitTimeout,
		pollInterval:    ctFlushFlowPollInterval,
		wait:            sleepWithContext,
	}
}

// CTFlushTwoISPIsolation returns the
// ct-flush-two-isp-isolation P0 scenario
// definition (MWAN-748).
//
// Callstack: cli > tests > [ct-flush-two-isp-isolation]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newCTFlushTwoISPIsolation (two_isp_ct_isolation.go)
//   - defaultCTFlushIsoTiming (two_isp_ct_isolation.go)
//
// What it does:
//  1. Starts a pure-Go DHCPv4 server in
//     namespace isp-a on nic1.101 while isp-b
//     uses static IPv4 198.51.101.10 in shared
//     conntrack zone 4.
//  2. Opens 4 active TCP connections on isp-a
//     and 4 on isp-b, rotates isp-a from
//     203.0.113.10 to 203.0.113.20, verifies all
//     4 isp-a connections fail echo while all 4
//     isp-b connections keep echoing, and opens
//     12 new isp-a TCP connections on
//     203.0.113.20.
//  3. Runs post-rotation bidirectional UDP
//     streams on both ISPs verifying zero loss,
//     >= 90% hardware offload, and zero BGP
//     route withdrawal at MTU 1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"ct-flush-two-isp-isolation" and verifies
//	per-ISP NXT_CT_FLUSH isolation at MTU 1500
//	and MTU 1600.
func CTFlushTwoISPIsolation() runner.Test {
	return newCTFlushTwoISPIsolation(defaultCTFlushIsoTiming())
}

func newCTFlushTwoISPIsolation(timing ctFlushIsoTiming) runner.Test {
	return newCTFlushIsolationTest(
		ctIsolationSpec{
			id: ctFlushTwoISPIsolationID,
			summary: "Verify NXT_CT_FLUSH on isp-a DHCPv4 lease change flushes isp-a TCP " +
				"connections while keeping isp-b TCP connections intact in the same zone",
			networkJSON:   ctFlushTwoISPIsolationNetworkJSON,
			ports:         multiISPPorts(),
			streamPrefix:  "ct-iso-",
			peerPublicIP:  netip.MustParseAddr("198.51.101.10"),
			peerLabel:     "isp-b",
			peerDropErr:   errCTFlushIsoISPBDropped,
			ispADstPort:   ctFlushIsoISPADstPort,
			peerDstPort:   ctFlushIsoISPBDstPort,
			postDstPort:   ctFlushIsoPostDstPort,
			ispABaseSrc:   ctFlushIsoISPABaseSrc,
			peerBaseSrc:   ctFlushIsoISPBBaseSrc,
			streamISPASrc: ctFlushIsoStreamISPASrc,
			streamISPADst: ctFlushIsoStreamISPADst,
			streamPeerSrc: ctFlushIsoStreamISPBSrc,
			streamPeerDst: ctFlushIsoStreamISPBDst,
		},
		timing,
	)
}

func newCTFlushIsolationTest(spec ctIsolationSpec, timing ctFlushIsoTiming) runner.Test {
	return runner.Test{
		ID:          spec.id,
		Summary:     spec.summary,
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: spec.networkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:      spec.ports,
		BIRDConfig: dscpVLANSteeringBIRDConf,
		DHCPv4Server: &runner.DHCPv4ServerSpec{
			Namespace:     ispANamespace,
			Link:          linkISPA,
			ServerIP:      netip.MustParseAddr("203.0.113.1"),
			ClientIP:      netip.MustParseAddr("203.0.113.10"),
			PrefixLen:     leaseChangeDHCPv4Prefix,
			RouterIP:      netip.MustParseAddr("203.0.113.1"),
			LeaseDuration: leaseChangeDHCPv4Duration,
			InitialDelay:  0,
		},
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  ctFlushIsolationStreams(spec),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newCTFlushIsolationAction(spec, timing),
		ActionBeforeTraffic:      true,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func ctFlushIsolationStreams(spec ctIsolationSpec) []runner.Stream {
	probeV4 := netip.MustParseAddr("10.0.0.2")
	ispAPub := netip.MustParseAddr("203.0.113.20")
	ispATarget := netip.MustParseAddr("198.51.100.2")
	ispBTarget := netip.MustParseAddr("198.51.102.2")
	ispAOutName := spec.streamPrefix + "isp-a-out"
	peerOutName := spec.streamPrefix + "peer-out"

	return []runner.Stream{
		udpStream(
			ispAOutName,
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(probeV4, spec.streamISPASrc),
			netip.AddrPortFrom(ispATarget, spec.streamISPADst),
			netip.AddrPortFrom(ispAPub, 0),
			netip.AddrPortFrom(ispATarget, spec.streamISPADst),
			"",
		),
		udpStream(
			spec.streamPrefix+"isp-a-reply",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(ispATarget, spec.streamISPADst),
			netip.AddrPortFrom(ispAPub, 0),
			netip.AddrPortFrom(ispATarget, spec.streamISPADst),
			netip.AddrPortFrom(probeV4, spec.streamISPASrc),
			ispAOutName,
		),
		udpStream(
			peerOutName,
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(probeV4, spec.streamPeerSrc),
			netip.AddrPortFrom(ispBTarget, spec.streamPeerDst),
			netip.AddrPortFrom(spec.peerPublicIP, 0),
			netip.AddrPortFrom(ispBTarget, spec.streamPeerDst),
			"",
		),
		udpStream(
			spec.streamPrefix+"peer-reply",
			ispBNamespace,
			probeNamespace,
			netip.AddrPortFrom(ispBTarget, spec.streamPeerDst),
			netip.AddrPortFrom(spec.peerPublicIP, 0),
			netip.AddrPortFrom(ispBTarget, spec.streamPeerDst),
			netip.AddrPortFrom(probeV4, spec.streamPeerSrc),
			peerOutName,
		),
	}
}

func newCTFlushIsolationAction(
	spec ctIsolationSpec,
	timing ctFlushIsoTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var pass uint16

	initialIP := netip.MustParseAddr("203.0.113.10")
	rotatedIP := netip.MustParseAddr("203.0.113.20")

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := pass
		pass++

		if passIdx > 0 {
			if err := rotateAndWaitIPv4Only(
				ctx,
				host,
				gatewayClient,
				initialIP,
				timing,
			); err != nil {
				slog.Error("reset isp-a lease before isolation check failed", "err", err)

				return fmt.Errorf("reset isp-a lease before isolation check: %w", err)
			}
		}

		portOffset := passIdx * ctFlushIsoPassPortStride
		srcOffset := passIdx * ctFlushIsoPassSrcStride

		ispAPool, err := openAndVerifyISPTCP(
			ctx,
			host,
			"pre-rotation-isp-a",
			ispANamespace,
			netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), spec.ispADstPort+portOffset),
			spec.ispABaseSrc+srcOffset,
			initialIP,
		)
		if err != nil {
			return err
		}

		defer func() { _ = ispAPool.Close() }()

		peerPool, err := openAndVerifyISPTCP(
			ctx,
			host,
			"pre-rotation-"+spec.peerLabel,
			ispBNamespace,
			netip.AddrPortFrom(netip.MustParseAddr("198.51.102.2"), spec.peerDstPort+portOffset),
			spec.peerBaseSrc+srcOffset,
			spec.peerPublicIP,
		)
		if err != nil {
			return err
		}

		defer func() { _ = peerPool.Close() }()

		if err := rotateAndWaitIPv4Only(ctx, host, gatewayClient, rotatedIP, timing); err != nil {
			slog.Error("rotate isp-a lease failed", "want_ip", rotatedIP, "err", err)

			return fmt.Errorf("rotate isp-a lease to %s: %w", rotatedIP, err)
		}

		if err := verifyISPAFlushed(ctx, ispAPool); err != nil {
			return err
		}

		if err := verifyPeerIntact(
			ctx,
			peerPool,
			spec.peerLabel,
			spec.peerPublicIP,
			spec.peerDropErr,
		); err != nil {
			return err
		}

		_ = ispAPool.Close()
		_ = peerPool.Close()

		return verifyPostRotationISPATCP(ctx, host, rotatedIP, spec.postDstPort+portOffset)
	}
}

func rotateAndWaitIPv4Only(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	wantIP netip.Addr,
	timing ctFlushIsoTiming,
) error {
	host.SetDHCPv4ClientIP(wantIP)

	waitCtx, cancel := context.WithTimeout(ctx, timing.waitTimeout)
	defer cancel()

	if err := host.WaitDHCPv4ClientIP(waitCtx, wantIP); err != nil {
		slog.Error("wait for isp-a DHCPv4 lease failed", "want_ip", wantIP, "err", err)

		return fmt.Errorf("wait for isp-a DHCPv4 lease %s: %w", wantIP, err)
	}

	if err := gatewayClient.WaitHealthy(waitCtx); err != nil {
		slog.Error("wait for gateway health after isp-a lease change failed", "err", err)

		return fmt.Errorf("wait for gateway health after isp-a lease change: %w", err)
	}

	return waitZone4SNATFlow(waitCtx, gatewayClient, wantIP, timing)
}

func waitZone4SNATFlow(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantIP netip.Addr,
	timing ctFlushIsoTiming,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timing.waitTimeout)
	defer cancel()

	wantToken := fmt.Sprintf("zone=4,nat(src=%s", wantIP)
	pollInterval := timing.pollInterval
	if pollInterval <= 0 {
		pollInterval = ctFlushFlowPollInterval
	}

	for {
		flows, err := gatewayClient.DumpFlows(waitCtx, ovsBridgeNameMWAN)
		if err == nil && strings.Contains(flows, wantToken) {
			return timing.wait(ctx, timing.reconcileSettle)
		}

		if waitErr := timing.wait(waitCtx, pollInterval); waitErr != nil {
			slog.Error(
				"timed out waiting for OVS zone 4 SNAT rule update",
				"want_ip",
				wantIP,
				"dump_err",
				err,
				"err",
				errCTFlushFlowTimeout,
			)

			return fmt.Errorf("%w (%s): %w", errCTFlushFlowTimeout, wantIP, waitErr)
		}
	}
}

func openAndVerifyISPTCP(
	ctx context.Context,
	host runner.Host,
	label string,
	recvNS string,
	dst netip.AddrPort,
	baseSrcPort uint16,
	wantSrcIP netip.Addr,
) (*runner.ActiveTCPHandle, error) {
	handle, err := host.OpenActiveTCP(
		ctx,
		runner.ActiveTCPSpec{
			SendNS:      probeNamespace,
			RecvNS:      recvNS,
			SrcIP:       netip.MustParseAddr("10.0.0.2"),
			Dst:         dst,
			ListenAddr:  netip.AddrPort{},
			BaseSrcPort: baseSrcPort,
			Connections: ctFlushIsoConns,
			DialTimeout: ctFlushIsoDialTimeout,
			IOTimeout:   ctFlushIsoEchoTimeout,
		},
	)
	if err != nil {
		slog.Error("open active TCP pool failed", "label", label, "err", err)

		return nil, fmt.Errorf("open %s TCP pool: %w", label, err)
	}

	if err := verifyHandleEcho(ctx, label, handle, wantSrcIP); err != nil {
		_ = handle.Close()

		return nil, err
	}

	slog.Info("verified pre-rotation active TCP pool", "label", label, "src_ip", wantSrcIP)

	return handle, nil
}

func verifyISPAFlushed(ctx context.Context, pool *runner.ActiveTCPHandle) error {
	rep, err := pool.ProbeEcho(ctx)
	if err != nil {
		slog.Error("probe stale isp-a TCP pool failed", "err", err)

		return fmt.Errorf("probe stale isp-a TCP pool: %w", err)
	}

	if rep.Succeeded > 0 {
		slog.Error(
			"stale isp-a TCP connections survived NXT_CT_FLUSH",
			"survived",
			rep.Succeeded,
			"total",
			rep.Total,
			"err",
			errCTFlushIsoISPBSurvived,
		)

		return fmt.Errorf(
			"%w: %d of %d survived",
			errCTFlushIsoISPBSurvived,
			rep.Succeeded,
			rep.Total,
		)
	}

	slog.Info("verified isp-a TCP connections flushed", "flushed", rep.Failed, "total", rep.Total)

	return nil
}

func verifyPeerIntact(
	ctx context.Context,
	pool *runner.ActiveTCPHandle,
	label string,
	wantSrcIP netip.Addr,
	dropErr error,
) error {
	if err := verifyHandleEcho(ctx, "post-flush-"+label, pool, wantSrcIP); err != nil {
		slog.Error(
			"active peer TCP connection dropped during isp-a flush",
			"peer",
			label,
			"err",
			err,
		)

		return fmt.Errorf("%w: %w", dropErr, err)
	}

	slog.Info(
		"verified peer TCP connections stayed intact after isp-a flush",
		"peer",
		label,
		"src_ip",
		wantSrcIP,
	)

	return nil
}

func verifyPostRotationISPATCP(
	ctx context.Context,
	host runner.Host,
	wantSrcIP netip.Addr,
	dstPort uint16,
) error {
	rep, err := host.RunTCPChurn(
		ctx,
		runner.TCPChurnSpec{
			SendNS:        probeNamespace,
			RecvNS:        ispANamespace,
			SrcIP:         netip.MustParseAddr("10.0.0.2"),
			Dst:           netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), dstPort),
			ExpectedSrcIP: wantSrcIP,
			Connections:   ctFlushIsoPostConns,
			Concurrency:   ctFlushIsoPostConcurrency,
			PayloadBytes:  0,
			DialTimeout:   ctFlushIsoDialTimeout,
		},
	)
	if err != nil {
		slog.Error("post-rotation isp-a TCP churn failed", "err", err)

		return fmt.Errorf("post-rotation isp-a TCP churn: %w", err)
	}

	if rep.Succeeded != ctFlushIsoPostConns || rep.Failed > 0 || rep.WrongSrcIP > 0 {
		slog.Error(
			"post-rotation isp-a TCP churn mismatch",
			"succeeded",
			rep.Succeeded,
			"failed",
			rep.Failed,
			"wrong_src_ip",
			rep.WrongSrcIP,
			"err",
			errCTFlushIsoPostFailed,
		)

		return fmt.Errorf(
			"%w: succeeded=%d failed=%d wrong_src=%d",
			errCTFlushIsoPostFailed,
			rep.Succeeded,
			rep.Failed,
			rep.WrongSrcIP,
		)
	}

	slog.Info(
		"verified post-rotation isp-a TCP connections",
		"count",
		rep.Succeeded,
		"ip",
		wantSrcIP,
	)

	return nil
}
