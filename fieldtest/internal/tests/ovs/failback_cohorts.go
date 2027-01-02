package ovs

// Multi-ISP failback cohort separation scenario (MWAN-791) verifies three
// distinct flow cohorts across an isp-a outage and recovery on BlueField-2 at
// MTU 1500 and MTU 1600:
//  1. Pre-outage flows opened on isp-b stay pinned on isp-b across the outage
//     and after isp-a recovers with zero resets or drops.
//  2. Outage-opened flows opened while isp-a is down stay pinned on isp-b
//     after isp-a recovers with zero resets or drops.
//  3. Post-recovery flows opened after isp-a recovers load-balance across both
//     isp-a and isp-b.
//
// The scenario covers IPv6 NPTv6, shared IPv4 NAT44, and static 1-to-1 IPv4
// NAT, and verifies >= 90% OVS-DOCA hardware offload, zero stuck drop flows,
// and zero BGP default route removal.
//
// Example:
//
//	Running multi-isp-failback-cohorts opens Cohort 1 on isp-b, blocks isp-a,
//	verifies Cohort 1, opens Cohort 2 on isp-b, restores isp-a, verifies both
//	Cohort 1 and Cohort 2 remain pinned on isp-b, and runs Cohort 3 batches
//	across both isp-a and isp-b.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/multi_isp_failback_cohorts_network.json
var multiISPFailbackCohortsNetworkJSON []byte

const (
	multiISPFailbackCohortsID = "multi-isp-failback-cohorts"

	cohortsDialTimeout       = 3 * time.Second
	cohortsEchoTimeout       = 2 * time.Second
	cohortsSelectMaxAttempts = 24
	cohortsPinnedCount       = 2
	cohortsBatchSessions     = 20
	cohortsBatchConcur       = 4
	cohortsPassPortStride    = 100
	cohortsPassSrcStride     = 500

	cohortsC1DstPortV6     = 48600
	cohortsC1DstPortV4     = 48630
	cohortsC1DstPortStatic = 48660
	cohortsC2DstPortV6     = 48670
	cohortsC2DstPortV4     = 48671
	cohortsC2DstPortStatic = 48672
	cohortsC3DstPortV6     = 48673
	cohortsC3DstPortV4     = 48674
	cohortsC3DstPortStatic = 48675
	cohortsStreamSrcPort   = 48690
	cohortsStreamDstPort   = 48691

	cohortsC1BaseSrcV6     = 50000
	cohortsC1BaseSrcV4     = 50100
	cohortsC1BaseSrcStatic = 50200
	cohortsC2BaseSrcV6     = 50300
	cohortsC2BaseSrcV4     = 50320
	cohortsC2BaseSrcStatic = 50340
	cohortsC3BaseSrcV6     = 50360
	cohortsC3BaseSrcV4     = 50420

	cohortsStaticInnerV4 = "10.0.0.3"
	cohortsStaticOuterV4 = "198.51.101.20"
	cohortsISPBMac       = "00:00:5e:00:53:03"

	cohortsSpeedDuration      = 10 * time.Second
	cohortsSpeedMTUPortStride = 20
	cohortsSpeedUDPMTUMinus   = 60
	cohortsSpeedPortTCPUpload = 5521
	cohortsSpeedPortTCPDown   = 5522
	cohortsSpeedPortTCPBidir  = 5523
	cohortsSpeedPortUDPUpload = 5524
	cohortsSpeedPortUDPDown   = 5525
	cohortsSpeedPortUDPBidir  = 5526
	cohortsSpeedPortSustained = 5527
	cohortsSpeedPortUDPGSO    = 5528
	cohortsSpeedPhaseCount    = 8
)

var (
	errCohortOpenFailed = errors.New("could not open required cohort TCP connections on isp-b")
	errCohortEchoFailed = errors.New("pinned cohort TCP connection failed echo")
	errCohortWrongSrcIP = errors.New("cohort TCP connection observed unexpected translated IP")
)

type cohortTiming struct {
	healthTimeout   time.Duration
	healthPoll      time.Duration
	reconcileSettle time.Duration
	now             func() time.Time
	wait            func(ctx context.Context, dur time.Duration) error
}

func defaultCohortTiming() cohortTiming {
	return cohortTiming{
		healthTimeout:   multiISPHealthTimeout,
		healthPoll:      multiISPHealthPoll,
		reconcileSettle: multiISPReconcileSettle,
		now:             time.Now,
		wait:            sleepWithContext,
	}
}

// MultiISPFailbackCohorts returns the
// multi-isp-failback-cohorts P0 scenario
// definition (MWAN-791).
//
// Callstack: cli > tests > [multi-isp-failback-cohorts]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newMultiISPFailbackCohorts (failback_cohorts.go)
//   - defaultCohortTiming (failback_cohorts.go)
//
// What it does:
//  1. Installs the two-ISP select-group config
//     with conntrack pinning for IPv4 and IPv6
//     plus static 1-to-1 IPv4 NAT on isp-b.
//  2. Verifies Cohort 1 (pre-outage on isp-b),
//     Cohort 2 (outage-opened on isp-b), and
//     Cohort 3 (post-recovery balanced across
//     isp-a and isp-b) at MTU 1500 and 1600.
//  3. Enforces >= 90% OVS-DOCA hardware offload,
//     zero stuck drop flows, and zero BGP route
//     withdrawals.
//
// Example:
//
//	The returned Test has ID
//	"multi-isp-failback-cohorts" and verifies
//	failback cohort separation across IPv6 NPTv6,
//	shared IPv4 NAT44, and static 1-to-1 IPv4.
func MultiISPFailbackCohorts() runner.Test {
	return newMultiISPFailbackCohorts(defaultCohortTiming())
}

func newMultiISPFailbackCohorts(timing cohortTiming) runner.Test {
	return runner.Test{
		ID: multiISPFailbackCohortsID,
		Summary: "Verify pre-outage and outage-opened flows stay pinned on isp-b after isp-a " +
			"recovers while new flows balance across both ISPs",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPFailbackCohortsNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        failbackCohortsPorts(),
		BIRDConfig:   dscpVLANSteeringBIRDConf,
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
		Streams:                  failbackCohortsPostRecoveryStreams(),
		Throughput:               failbackCohortsThroughputSpec(),
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newFailbackCohortsAction(timing),
		ActionBeforeTraffic:      true,
		ActionCleanup:            multiISPDegradedCleanup,
		WatchAfterAction:         false,
	}
}

func failbackCohortsThroughputSpec() *runner.ThroughputSpec {
	tcpSpec := runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        cohortsSpeedDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        ispANamespace,
		ServerBind:      "2001:db8:20::2",
		ClientNS:        probeNamespace,
		ClientBind:      "fd00:10::2",
		TargetAddr:      "2001:db8:20::2",
		Port:            cohortsSpeedPortTCPUpload,
		MTUPortStride:   cohortsSpeedMTUPortStride,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPA,
		Phases:          nil,
	}

	udpSpec := tcpSpec
	udpSpec.Protocol = protocolNameUDP
	udpSpec.ParallelStreams = speedParallelUDP
	udpSpec.Bitrate = udpUncappedBit

	udpGSOSpec := udpSpec
	udpGSOSpec.ParallelStreams = 0

	sustainedTCPSpec := tcpSpec
	sustainedTCPSpec.Duration = speedBenchmarkDuration

	spec := tcpSpec
	spec.Phases = make([]runner.ThroughputPhase, 0, cohortsSpeedPhaseCount)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"v6-ct-tcp",
			cohortsSpeedPortTCPUpload,
			cohortsSpeedPortTCPDown,
			cohortsSpeedPortTCPBidir,
			0,
			nil,
		)...,
	)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"v6-ct-udp",
			cohortsSpeedPortUDPUpload,
			cohortsSpeedPortUDPDown,
			cohortsSpeedPortUDPBidir,
			cohortsSpeedUDPMTUMinus,
			&udpSpec,
		)...,
	)
	spec.Phases = append(
		spec.Phases,
		runner.ThroughputPhase{
			Name:            "v6-ct-tcp-sustained-60s",
			Bidirectional:   true,
			Reverse:         false,
			Port:            cohortsSpeedPortSustained,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            &sustainedTCPSpec,
			Driver:          nil,
		},
		runner.ThroughputPhase{
			Name:            "v6-ct-udp-gso-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            cohortsSpeedPortUDPGSO,
			PayloadBytes:    0,
			PayloadMTUMinus: cohortsSpeedUDPMTUMinus,
			Spec:            &udpGSOSpec,
			Driver:          runner.UDPGSOThroughputDriver{},
		},
	)

	return &spec
}

func failbackCohortsPostRecoveryStreams() []runner.Stream {
	innerV4 := netip.MustParseAddr(cohortsStaticInnerV4)
	outerV4 := netip.MustParseAddr(cohortsStaticOuterV4)
	remoteV4 := netip.MustParseAddr("198.51.103.2")

	return []runner.Stream{
		{
			Name:   "failback-static-1to1-out",
			SendNS: probeNamespace,
			RecvNS: ispBNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(innerV4, cohortsStreamSrcPort),
				Dst:  netip.AddrPortFrom(remoteV4, cohortsStreamDstPort),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(outerV4, cohortsStreamSrcPort),
				Dst:  netip.AddrPortFrom(remoteV4, cohortsStreamDstPort),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS:         defaultRatePPS,
			ReplyTo:         "",
			PayloadMTUMinus: 0,
		},
		{
			Name:   "failback-static-1to1-in",
			SendNS: ispBNamespace,
			RecvNS: probeNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(remoteV4, cohortsStreamDstPort),
				Dst:  netip.AddrPortFrom(outerV4, cohortsStreamSrcPort),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(remoteV4, cohortsStreamDstPort),
				Dst:  netip.AddrPortFrom(innerV4, cohortsStreamSrcPort),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS:         defaultRatePPS,
			ReplyTo:         "",
			PayloadMTUMinus: 0,
		},
	}
}

func failbackCohortsPorts() []runner.HostPort {
	ports := multiISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == probeNamespace && ports[idx].Link == linkProbeNIC {
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(cohortsStaticInnerV4+"/32"),
			)
		}

		if ports[idx].Namespace == ispBNamespace && ports[idx].Link == linkISPB {
			ports[idx].Neighbors = append(
				ports[idx].Neighbors,
				runner.HostNeighbor{
					IP:  netip.MustParseAddr(cohortsStaticOuterV4),
					MAC: cohortsISPBMac,
				},
			)
		}
	}

	return ports
}

type cohortPoolSet struct {
	name       string
	handles    []*runner.ActiveTCPHandle
	expectedIP netip.Addr
}

func (s *cohortPoolSet) closeAll() {
	for _, handle := range s.handles {
		if handle != nil {
			_ = handle.Close()
		}
	}

	s.handles = nil
}

func newFailbackCohortsAction(
	timing cohortTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := pass
		pass++

		portOffset := passIdx * cohortsPassPortStride
		srcOffset := passIdx * cohortsPassSrcStride

		if err := waitCohortHealth(ctx, gatewayClient, true, timing); err != nil {
			return err
		}

		cohort1, err := openPreOutageCohorts(ctx, host, portOffset, srcOffset)
		if err != nil {
			return err
		}
		defer closeCohortSets(cohort1)

		cohort2, err := runOutageAndOpenCohort2(
			ctx,
			host,
			gatewayClient,
			cohort1,
			portOffset,
			srcOffset,
			timing,
		)
		if err != nil {
			return err
		}
		defer closeCohortSets(cohort2)

		if err := verifyCohortSets(ctx, "post-recovery-cohort1", cohort1); err != nil {
			return err
		}

		if err := verifyCohortSets(ctx, "post-recovery-cohort2", cohort2); err != nil {
			return err
		}

		closeCohortSets(cohort2)
		closeCohortSets(cohort1)

		return verifyPostRecoveryCohort3(ctx, host, portOffset, srcOffset)
	}
}

func closeCohortSets(sets []*cohortPoolSet) {
	for _, set := range sets {
		if set != nil {
			set.closeAll()
		}
	}
}

func ispBExpectedV6() netip.Addr {
	return translateNPTv648(
		netip.MustParseAddr("fd00:10::2"),
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:11::"),
	)
}

type cohortOpener func(
	ctx context.Context,
	host runner.Host,
	name string,
	srcIP netip.Addr,
	dst netip.AddrPort,
	baseSrcPort uint16,
	expectedSrcIP netip.Addr,
) (*cohortPoolSet, error)

type cohortTripletSpec struct {
	prefix        string
	opener        cohortOpener
	dstPortV6     uint16
	dstPortV4     uint16
	dstPortStatic uint16
	baseSrcV6     uint16
	baseSrcV4     uint16
	baseSrcStatic uint16
}

func openCohortTriplet(
	ctx context.Context,
	host runner.Host,
	spec cohortTripletSpec,
) ([]*cohortPoolSet, error) {
	v6Set, err := spec.opener(
		ctx,
		host,
		spec.prefix+"-v6",
		netip.MustParseAddr("fd00:10::2"),
		netip.AddrPortFrom(netip.MustParseAddr("2001:db8:22::2"), spec.dstPortV6),
		spec.baseSrcV6,
		ispBExpectedV6(),
	)
	if err != nil {
		return nil, err
	}

	v4Set, err := spec.opener(
		ctx,
		host,
		spec.prefix+"-v4-shared",
		netip.MustParseAddr("10.0.0.2"),
		netip.AddrPortFrom(netip.MustParseAddr("198.51.103.2"), spec.dstPortV4),
		spec.baseSrcV4,
		netip.MustParseAddr("198.51.101.10"),
	)
	if err != nil {
		v6Set.closeAll()

		return nil, err
	}

	staticSet, err := openDirectISPBCohort(
		ctx,
		host,
		spec.prefix+"-v4-static",
		netip.MustParseAddr(cohortsStaticInnerV4),
		netip.AddrPortFrom(netip.MustParseAddr("198.51.103.2"), spec.dstPortStatic),
		spec.baseSrcStatic,
		netip.MustParseAddr(cohortsStaticOuterV4),
	)
	if err != nil {
		v4Set.closeAll()
		v6Set.closeAll()

		return nil, err
	}

	return []*cohortPoolSet{v6Set, v4Set, staticSet}, nil
}

func openPreOutageCohorts(
	ctx context.Context,
	host runner.Host,
	portOffset uint16,
	srcOffset uint16,
) ([]*cohortPoolSet, error) {
	return openCohortTriplet(
		ctx,
		host,
		cohortTripletSpec{
			prefix:        "cohort1",
			opener:        openPinnedSelectCohort,
			dstPortV6:     cohortsC1DstPortV6 + portOffset,
			dstPortV4:     cohortsC1DstPortV4 + portOffset,
			dstPortStatic: cohortsC1DstPortStatic + portOffset,
			baseSrcV6:     cohortsC1BaseSrcV6 + srcOffset,
			baseSrcV4:     cohortsC1BaseSrcV4 + srcOffset,
			baseSrcStatic: cohortsC1BaseSrcStatic + srcOffset,
		},
	)
}

func runOutageAndOpenCohort2(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	cohort1 []*cohortPoolSet,
	portOffset uint16,
	srcOffset uint16,
	timing cohortTiming,
) ([]*cohortPoolSet, error) {
	slog.Info("blocking isp-a health probe targets for failback cohorts outage")

	if err := setISPAHealthTargets(ctx, host, false); err != nil {
		return nil, err
	}

	restoreNeeded := true
	defer func() {
		if !restoreNeeded {
			return
		}

		if restoreErr := setISPAHealthTargets(
			context.WithoutCancel(ctx),
			host,
			true,
		); restoreErr != nil {
			slog.Error("deferred restore of isp-a targets failed", "err", restoreErr)
		}
	}()

	if err := waitCohortHealth(ctx, gatewayClient, false, timing); err != nil {
		return nil, err
	}

	if err := timing.wait(ctx, timing.reconcileSettle); err != nil {
		return nil, err
	}

	if err := verifyCohortSets(ctx, "during-outage-cohort1", cohort1); err != nil {
		return nil, err
	}

	cohort2, err := openOutageCohorts(ctx, host, portOffset, srcOffset)
	if err != nil {
		return nil, err
	}

	slog.Info("restoring isp-a health probe targets for failback cohorts recovery")

	if err := setISPAHealthTargets(ctx, host, true); err != nil {
		closeCohortSets(cohort2)

		return nil, err
	}

	restoreNeeded = false

	if err := waitCohortHealth(ctx, gatewayClient, true, timing); err != nil {
		closeCohortSets(cohort2)

		return nil, err
	}

	if err := timing.wait(ctx, timing.reconcileSettle); err != nil {
		closeCohortSets(cohort2)

		return nil, err
	}

	return cohort2, nil
}

func openOutageCohorts(
	ctx context.Context,
	host runner.Host,
	portOffset uint16,
	srcOffset uint16,
) ([]*cohortPoolSet, error) {
	return openCohortTriplet(
		ctx,
		host,
		cohortTripletSpec{
			prefix:        "cohort2",
			opener:        openDirectISPBCohort,
			dstPortV6:     cohortsC2DstPortV6 + portOffset,
			dstPortV4:     cohortsC2DstPortV4 + portOffset,
			dstPortStatic: cohortsC2DstPortStatic + portOffset,
			baseSrcV6:     cohortsC2BaseSrcV6 + srcOffset,
			baseSrcV4:     cohortsC2BaseSrcV4 + srcOffset,
			baseSrcStatic: cohortsC2BaseSrcStatic + srcOffset,
		},
	)
}

func openPinnedSelectCohort(
	ctx context.Context,
	host runner.Host,
	name string,
	srcIP netip.Addr,
	dst netip.AddrPort,
	baseSrcPort uint16,
	expectedSrcIP netip.Addr,
) (*cohortPoolSet, error) {
	set := &cohortPoolSet{
		name:       name,
		handles:    make([]*runner.ActiveTCPHandle, 0, cohortsPinnedCount),
		expectedIP: expectedSrcIP,
	}

	for attempt := range uint16(cohortsSelectMaxAttempts) {
		if len(set.handles) >= cohortsPinnedCount {
			break
		}

		handle, err := host.OpenActiveTCP(
			ctx,
			runner.ActiveTCPSpec{
				SendNS:      probeNamespace,
				RecvNS:      ispBNamespace,
				SrcIP:       srcIP,
				Dst:         netip.AddrPortFrom(dst.Addr(), dst.Port()+attempt),
				ListenAddr:  netip.AddrPort{},
				BaseSrcPort: baseSrcPort + attempt,
				Connections: 1,
				DialTimeout: cohortsDialTimeout,
				IOTimeout:   cohortsEchoTimeout,
			},
		)
		if err != nil {
			continue
		}

		if verifyErr := verifyHandleEcho(ctx, name, handle, expectedSrcIP); verifyErr != nil {
			_ = handle.Close()

			continue
		}

		set.handles = append(set.handles, handle)
	}

	if len(set.handles) < cohortsPinnedCount {
		opened := len(set.handles)
		set.closeAll()
		slog.Error(
			"failed to open pre-outage select cohort on isp-b",
			"cohort",
			name,
			"opened",
			opened,
			"want",
			cohortsPinnedCount,
			"err",
			errCohortOpenFailed,
		)

		return nil, fmt.Errorf(
			"%w (%s): opened %d want %d",
			errCohortOpenFailed,
			name,
			opened,
			cohortsPinnedCount,
		)
	}

	slog.Info("opened pinned select cohort on isp-b", "cohort", name, "count", len(set.handles))

	return set, nil
}

func openDirectISPBCohort(
	ctx context.Context,
	host runner.Host,
	name string,
	srcIP netip.Addr,
	dst netip.AddrPort,
	baseSrcPort uint16,
	expectedSrcIP netip.Addr,
) (*cohortPoolSet, error) {
	handle, err := host.OpenActiveTCP(
		ctx,
		runner.ActiveTCPSpec{
			SendNS:      probeNamespace,
			RecvNS:      ispBNamespace,
			SrcIP:       srcIP,
			Dst:         dst,
			ListenAddr:  netip.AddrPort{},
			BaseSrcPort: baseSrcPort,
			Connections: cohortsPinnedCount,
			DialTimeout: cohortsDialTimeout,
			IOTimeout:   cohortsEchoTimeout,
		},
	)
	if err != nil {
		slog.Error("open isp-b cohort failed", "cohort", name, "err", err)

		return nil, fmt.Errorf("open cohort %s: %w", name, err)
	}

	if err := verifyHandleEcho(ctx, name, handle, expectedSrcIP); err != nil {
		_ = handle.Close()

		return nil, err
	}

	slog.Info("opened direct cohort on isp-b", "cohort", name, "count", cohortsPinnedCount)

	return &cohortPoolSet{
		name:       name,
		handles:    []*runner.ActiveTCPHandle{handle},
		expectedIP: expectedSrcIP,
	}, nil
}

func verifyCohortSets(ctx context.Context, phase string, sets []*cohortPoolSet) error {
	for _, set := range sets {
		for _, handle := range set.handles {
			if err := verifyHandleEcho(
				ctx,
				phase+":"+set.name,
				handle,
				set.expectedIP,
			); err != nil {
				return err
			}
		}
	}

	slog.Info("verified pinned cohort sets remain on isp-b", "phase", phase, "sets", len(sets))

	return nil
}

func verifyHandleEcho(
	ctx context.Context,
	label string,
	handle *runner.ActiveTCPHandle,
	wantSrcIP netip.Addr,
) error {
	rep, err := handle.ProbeEcho(ctx)
	if err != nil {
		slog.Error("cohort echo probe error", "label", label, "err", err)

		return fmt.Errorf("probe %s: %w", label, err)
	}

	if rep.Succeeded == 0 || rep.Failed > 0 || rep.Succeeded < rep.Total {
		slog.Error(
			"pinned cohort connection failed echo",
			"label",
			label,
			"succeeded",
			rep.Succeeded,
			"failed",
			rep.Failed,
			"total",
			rep.Total,
			"err",
			errCohortEchoFailed,
		)

		return fmt.Errorf(
			"%w (%s): succeeded=%d failed=%d total=%d",
			errCohortEchoFailed,
			label,
			rep.Succeeded,
			rep.Failed,
			rep.Total,
		)
	}

	for _, addr := range rep.ObservedSrcIPs {
		if addr != wantSrcIP {
			slog.Error(
				"cohort connection observed unexpected translated IP",
				"label",
				label,
				"got",
				addr,
				"want",
				wantSrcIP,
				"err",
				errCohortWrongSrcIP,
			)

			return fmt.Errorf(
				"%w (%s): got %s want %s",
				errCohortWrongSrcIP,
				label,
				addr,
				wantSrcIP,
			)
		}
	}

	return nil
}

func verifyPostRecoveryCohort3(
	ctx context.Context,
	host runner.Host,
	portOffset uint16,
	srcOffset uint16,
) error {
	v6Report, err := host.RunColdTCP(
		ctx,
		coldTCPV6Spec(
			cohortsC3DstPortV6+portOffset,
			cohortsC3BaseSrcV6+srcOffset,
			cohortsBatchSessions,
			cohortsBatchConcur,
		),
	)
	if err != nil {
		slog.Error("cohort3 IPv6 batch failed", "err", err)

		return fmt.Errorf("run cohort3 IPv6 batch: %w", err)
	}

	if err := ValidateColdTCPReport(
		"cohort3-v6",
		v6Report,
		cohortsBatchSessions,
		true,
	); err != nil {
		return err
	}

	v4Report, err := host.RunColdTCP(
		ctx,
		coldTCPV4Spec(
			cohortsC3DstPortV4+portOffset,
			cohortsC3BaseSrcV4+srcOffset,
			cohortsBatchSessions,
			cohortsBatchConcur,
		),
	)
	if err != nil {
		slog.Error("cohort3 IPv4 batch failed", "err", err)

		return fmt.Errorf("run cohort3 IPv4 batch: %w", err)
	}

	if err := ValidateColdTCPReport(
		"cohort3-v4",
		v4Report,
		cohortsBatchSessions,
		true,
	); err != nil {
		return err
	}

	staticSet, err := openDirectISPBCohort(
		ctx,
		host,
		"cohort3-v4-static",
		netip.MustParseAddr(cohortsStaticInnerV4),
		netip.AddrPortFrom(netip.MustParseAddr("198.51.103.2"), cohortsC3DstPortStatic+portOffset),
		0,
		netip.MustParseAddr(cohortsStaticOuterV4),
	)
	if err != nil {
		return err
	}

	staticSet.closeAll()

	slog.Info(
		"verified post-recovery cohort3 balanced across both ISPs",
		"v6_succeeded",
		v6Report.Succeeded,
		"v4_succeeded",
		v4Report.Succeeded,
	)

	return nil
}

func waitCohortHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantISPAHealthy bool,
	timing cohortTiming,
) error {
	return waitSoakProviderHealth(
		ctx,
		gatewayClient,
		wantISPAHealthy,
		soakMidrunOutageTiming{
			preOutageDuration:    0,
			outageDuration:       0,
			postRecoveryDuration: 0,
			healthTimeout:        timing.healthTimeout,
			healthPoll:           timing.healthPoll,
			reconcileSettle:      timing.reconcileSettle,
			now:                  timing.now,
			wait:                 timing.wait,
		},
	)
}
