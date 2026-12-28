package ovs

// Sustained soak with mid-run ISP outage scenario (MWAN-790) runs three
// back-to-back paced bidirectional UDP soak phases totaling 600 seconds at
// 4 Gbps per direction across BlueField-2 at MTU 1500 and MTU 1600: 180 s
// pre-outage on isp-a, 180 s during an isp-a outage on isp-b, and 240 s
// post-recovery back on isp-a. The scenario verifies non-zero Mbps and PPS in
// both directions on every phase, at least 90% OVS-DOCA hardware offload, zero
// stuck drop flows, zero BGP default route withdrawal, and reports
// delta_chip_internal_oob alongside UDP packet loss and totals.
//
// Example:
//
//	Running sustained-soak-midrun-outage runs 180 s on isp-a, blocks isp-a
//	health targets to fail over to isp-b for 180 s, restores isp-a to fail back
//	for 240 s, and restores isp-a targets on any error or cancellation.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	sustainedSoakMidrunOutageID    = "sustained-soak-midrun-outage"
	soakMidrunOutageBitrate        = "4G"
	soakPreOutageDuration          = 180 * time.Second
	soakOutageDuration             = 180 * time.Second
	soakPostRecoveryDuration       = 240 * time.Second
	soakPreOutagePort              = 5341
	soakOutagePort                 = 5342
	soakPostRecoveryPort           = 5343
	soakMidrunOutageMTUPortStride  = 10
	soakMidrunOutagePhasePre       = "pre-outage"
	soakMidrunOutagePhaseOutage    = "outage"
	soakMidrunOutagePhaseRecovered = "post-recovery"
)

var errSoakPhaseZeroThroughput = errors.New("soak phase recorded zero directional throughput")

type soakMidrunOutageTiming struct {
	preOutageDuration    time.Duration
	outageDuration       time.Duration
	postRecoveryDuration time.Duration
	healthTimeout        time.Duration
	healthPoll           time.Duration
	reconcileSettle      time.Duration
	now                  func() time.Time
	wait                 func(ctx context.Context, dur time.Duration) error
}

func defaultSoakMidrunOutageTiming() soakMidrunOutageTiming {
	return soakMidrunOutageTiming{
		preOutageDuration:    soakPreOutageDuration,
		outageDuration:       soakOutageDuration,
		postRecoveryDuration: soakPostRecoveryDuration,
		healthTimeout:        multiISPHealthTimeout,
		healthPoll:           multiISPHealthPoll,
		reconcileSettle:      multiISPReconcileSettle,
		now:                  time.Now,
		wait:                 sleepWithContext,
	}
}

// SustainedSoakMidrunOutage returns the
// sustained-soak-midrun-outage scenario
// definition (MWAN-790).
//
// Callstack: cli > tests > [sustained-soak-midrun-outage]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newSustainedSoakMidrunOutage (soak_midrun_outage.go)
//   - defaultSoakMidrunOutageTiming (soak_midrun_outage.go)
//
// What it does:
//  1. Installs the two-ISP primary/backup OVS-DOCA
//     config on BlueField-2 and starts BIRD on
//     probe.
//  2. Runs 180 s of 4 Gbps/dir UDP on isp-a,
//     fails isp-a to shift traffic to isp-b for
//     180 s, and restores isp-a for 240 s across
//     both MTU 1500 and MTU 1600.
//  3. Verifies non-zero Mbps and PPS in both
//     directions on every phase, at least 90%
//     hardware offload, zero stuck drop flows,
//     and zero BGP default route removal.
//
// Example:
//
//	The returned Test has ID
//	"sustained-soak-midrun-outage" and runs a
//	600-second 4 Gbps bidirectional soak with a
//	minute-3 to minute-6 isp-a outage.
func SustainedSoakMidrunOutage() runner.Test {
	return newSustainedSoakMidrunOutage(defaultSoakMidrunOutageTiming())
}

func newSustainedSoakMidrunOutage(timing soakMidrunOutageTiming) runner.Test {
	return runner.Test{
		ID: sustainedSoakMidrunOutageID,
		Summary: "Run 600-second 4 Gbps bidirectional UDP soak across a minute-3 to minute-6 " +
			"isp-a outage with OVS-DOCA hardware offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPFailoverNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        multiISPPorts(),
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
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newSustainedSoakMidrunOutageAction(timing),
		ActionBeforeTraffic:      false,
		ActionCleanup:            multiISPDegradedCleanup,
		WatchAfterAction:         false,
	}
}

func newSustainedSoakMidrunOutageAction(
	timing soakMidrunOutageTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var passCounter atomic.Int64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := int(passCounter.Add(1) - 1)
		mtu := mtuStandard
		if passIdx > 0 {
			mtu = mtuJumbo
		}

		portOffset := passIdx * soakMidrunOutageMTUPortStride

		if err := waitSoakProviderHealth(ctx, gatewayClient, true, timing); err != nil {
			return err
		}

		if err := runSoakPhase(
			ctx,
			host,
			soakMidrunOutagePhasePre,
			ispANamespace,
			linkISPA,
			soakPreOutagePort+portOffset,
			mtu,
			timing.preOutageDuration,
		); err != nil {
			return err
		}

		if err := runSoakOutagePhase(
			ctx,
			host,
			gatewayClient,
			soakOutagePort+portOffset,
			mtu,
			timing,
		); err != nil {
			return err
		}

		if err := waitSoakProviderHealth(ctx, gatewayClient, true, timing); err != nil {
			return err
		}

		if err := timing.wait(ctx, timing.reconcileSettle); err != nil {
			return err
		}

		return runSoakPhase(
			ctx,
			host,
			soakMidrunOutagePhaseRecovered,
			ispANamespace,
			linkISPA,
			soakPostRecoveryPort+portOffset,
			mtu,
			timing.postRecoveryDuration,
		)
	}
}

func runSoakOutagePhase(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	port int,
	mtu int,
	timing soakMidrunOutageTiming,
) error {
	slog.Info("blocking isp-a health probe targets for mid-run soak outage")

	if err := setISPAHealthTargets(ctx, host, false); err != nil {
		return err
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
			slog.Error("deferred restore of isp-a health targets failed", "err", restoreErr)
		}
	}()

	if err := waitSoakProviderHealth(ctx, gatewayClient, false, timing); err != nil {
		return err
	}

	if err := timing.wait(ctx, timing.reconcileSettle); err != nil {
		return err
	}

	if err := runSoakPhase(
		ctx,
		host,
		soakMidrunOutagePhaseOutage,
		ispBNamespace,
		linkISPB,
		port,
		mtu,
		timing.outageDuration,
	); err != nil {
		return err
	}

	slog.Info("restoring isp-a health probe targets for mid-run soak recovery")

	if err := setISPAHealthTargets(ctx, host, true); err != nil {
		return err
	}

	restoreNeeded = false

	return nil
}

func runSoakPhase(
	ctx context.Context,
	host runner.Host,
	phaseName string,
	serverNS string,
	downloadLink string,
	port int,
	mtu int,
	duration time.Duration,
) error {
	spec := runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   true,
		Reverse:         false,
		ParallelStreams: 0,
		Duration:        duration,
		Bitrate:         soakMidrunOutageBitrate,
		PayloadBytes:    0,
		ServerNS:        serverNS,
		ServerBind:      multiISPDegradedServerIP,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      multiISPDegradedServerIP,
		Port:            port,
		MTUPortStride:   0,
		UploadLink:      linkProbeNIC,
		DownloadLink:    downloadLink,
		Phases:          nil,
	}

	slog.Info(
		"starting soak phase",
		"phase",
		phaseName,
		"isp",
		serverNS,
		"mtu",
		mtu,
		"port",
		port,
		"duration",
		duration,
	)

	rep, err := host.RunThroughput(ctx, spec, mtu)
	if err != nil {
		slog.Error("soak phase failed", "phase", phaseName, "isp", serverNS, "err", err)

		return fmt.Errorf("soak phase %s (%s): %w", phaseName, serverNS, err)
	}

	slog.Info(
		"finished soak phase",
		"phase",
		phaseName,
		"isp",
		serverNS,
		"mtu",
		mtu,
		"upload_mbps",
		rep.UploadMbps,
		"download_mbps",
		rep.DownloadMbps,
		"upload_pps",
		rep.UploadPPS,
		"download_pps",
		rep.DownloadPPS,
		"udp_lost_packets",
		rep.UDPLostPackets,
		"udp_packets",
		rep.UDPPackets,
	)

	if rep.UploadMbps <= 0 || rep.DownloadMbps <= 0 || rep.UploadPPS <= 0 || rep.DownloadPPS <= 0 {
		slog.Error(
			"soak phase recorded zero directional throughput",
			"phase",
			phaseName,
			"isp",
			serverNS,
			"err",
			errSoakPhaseZeroThroughput,
		)

		return fmt.Errorf("%w: phase %s (%s)", errSoakPhaseZeroThroughput, phaseName, serverNS)
	}

	return nil
}

func waitSoakProviderHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantISPAHealthy bool,
	timing soakMidrunOutageTiming,
) error {
	deadline := timing.now().Add(timing.healthTimeout)

	for {
		statuses, err := gatewayClient.ProviderStatuses(ctx)
		if err == nil && providersMatchFamilyHealth(statuses, wantISPAHealthy, wantISPAHealthy) {
			return nil
		}

		if !timing.now().Before(deadline) {
			slog.Error(
				"provider health did not converge during soak",
				"want_isp_a_healthy",
				wantISPAHealthy,
				"err",
				errProviderHealthTimeout,
			)

			return fmt.Errorf(
				"%w (isp-a=%t, isp-b=true)",
				errProviderHealthTimeout,
				wantISPAHealthy,
			)
		}

		if err := timing.wait(ctx, timing.healthPoll); err != nil {
			return err
		}
	}
}
