package ovs

// Offline IPv4 lease change on startup (MWAN-748) verifies that mwan-daemon
// detects a DHCPv4 lease change that occurred while the daemon was stopped,
// installs the new NAT44 OpenFlow bundle on startup, and sends NXT_CT_FLUSH
// for the stale public IPv4 address left in br-mwan from the prior run.
//
// Example:
//
//	Running ct-flush-offline-change-on-startup opens 8 active TCP connections
//	on 203.0.113.10, stops mwan-daemon while confirming OVS keeps those 8
//	connections echoing offline, rotates the DHCPv4 server to 203.0.113.20,
//	starts mwan-daemon, verifies startup NXT_CT_FLUSH removes all 8 zone-4
//	entries so old sockets fail echo, and verifies 16 new TCP connections
//	succeed on 203.0.113.20 with >= 90% hardware offload.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ctFlushOfflineStartupID = "ct-flush-offline-change-on-startup"

	ctFlushOfflineActiveDstPort  = 49400
	ctFlushOfflinePostDstPort    = 49420
	ctFlushOfflineActiveBaseSrc  = 24000
	ctFlushOfflinePassPortStride = 10
	ctFlushOfflinePassSrcStride  = 100
	ctFlushOfflineFlushWaitLimit = 10 * time.Second
	ctFlushOfflineRestartTimeout = 30 * time.Second
)

var (
	errCTFlushOfflineTCPDropped = errors.New(
		"active TCP connection dropped while mwan-daemon was stopped",
	)
	errCTFlushOfflineTupleSurvived = errors.New(
		"stale zone-4 conntrack tuple survived offline lease change on startup",
	)
)

// CTFlushOfflineChangeOnStartup returns the
// ct-flush-offline-change-on-startup P0 scenario
// definition (MWAN-748).
//
// Callstack: cli > tests > [ct-flush-offline-change-on-startup]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newCTFlushOfflineChangeOnStartup (offline_ct_flush_startup.go)
//   - defaultCTFlushIsoTiming (two_isp_ct_isolation.go)
//
// What it does:
//  1. Starts DHCPv4 (203.0.113.10/24) and
//     DHCPv6-PD (2001:db8:10::/48) servers in
//     namespace isp on nic1.
//  2. Opens 8 active TCP connections on
//     203.0.113.10, captures all 8 zone-4
//     conntrack tuples, stops mwan-daemon, and
//     confirms OVS keeps all 8 connections alive
//     offline.
//  3. Rotates DHCPv4 to 203.0.113.20 and
//     DHCPv6-PD to 2001:db8:11::/48 while
//     mwan-daemon is stopped, starts
//     mwan-daemon, verifies startup NXT_CT_FLUSH
//     clears all 8 zone-4 tuples and breaks the
//     old sockets, and verifies 16 new TCP
//     connections succeed on 203.0.113.20.
//  4. Runs post-startup dual-stack UDP streams
//     verifying zero loss, >= 90% hardware
//     offload, and zero BGP route withdrawal at
//     MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ct-flush-offline-change-on-startup" and
//	runs at MTU 1500 and MTU 1600.
func CTFlushOfflineChangeOnStartup() runner.Test {
	return newCTFlushOfflineChangeOnStartup(defaultCTFlushIsoTiming())
}

func newCTFlushOfflineChangeOnStartup(timing ctFlushIsoTiming) runner.Test {
	return newLeaseRotationTest(
		ctFlushOfflineStartupID,
		"Verify offline IPv4 lease change while mwan-daemon is stopped triggers "+
			"NXT_CT_FLUSH on startup",
		"ct-offline-",
		newCTFlushOfflineStartupAction(timing),
	)
}

func newCTFlushOfflineStartupAction(
	timing ctFlushIsoTiming,
) func(ctx context.Context, host runner.Host, gatewayClient runner.Gateway) error {
	var pass uint16

	initialIP := netip.MustParseAddr("203.0.113.10")
	rotatedIP := netip.MustParseAddr("203.0.113.20")
	initialPrefix := netip.MustParsePrefix("2001:db8:10::/48")
	rotatedPrefix := netip.MustParsePrefix("2001:db8:11::/48")

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := pass
		pass++

		if passIdx > 0 {
			if err := rotateAndWaitLease(
				ctx,
				host,
				gatewayClient,
				initialIP,
				initialPrefix,
			); err != nil {
				slog.Error("reset lease before offline startup check failed", "err", err)

				return fmt.Errorf("reset lease before offline startup check: %w", err)
			}

			if err := waitZone4SNATFlow(ctx, gatewayClient, initialIP, timing); err != nil {
				return err
			}
		}

		portOffset := passIdx * ctFlushOfflinePassPortStride
		srcOffset := passIdx * ctFlushOfflinePassSrcStride
		activeDstPort := ctFlushOfflineActiveDstPort + portOffset
		activeBaseSrc := ctFlushOfflineActiveBaseSrc + srcOffset

		pool, err := openAndVerifyPreRotationTCP(ctx, host, initialIP, activeDstPort, activeBaseSrc)
		if err != nil {
			return err
		}

		defer func() { _ = pool.Close() }()

		preTuples, err := captureOfflineBaselineCTTuples(
			ctx,
			gatewayClient,
			initialIP,
			activeDstPort,
			activeBaseSrc,
		)
		if err != nil {
			return err
		}

		if err := runOfflineLeaseTransition(
			ctx,
			host,
			gatewayClient,
			pool,
			initialIP,
			rotatedIP,
			rotatedPrefix,
			timing,
		); err != nil {
			return err
		}

		if err := waitZone4TuplesFlushed(ctx, gatewayClient, preTuples, timing); err != nil {
			return err
		}

		if err := verifyStaleTCPFlushed(ctx, pool); err != nil {
			return err
		}

		_ = pool.Close()

		return verifyPostRotationNewTCP(ctx, host, rotatedIP, ctFlushOfflinePostDstPort+portOffset)
	}
}

func captureOfflineBaselineCTTuples(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantNATIP netip.Addr,
	dstPort uint16,
	baseSrc uint16,
) ([]string, error) {
	dump, err := gatewayClient.DumpConntrack(ctx)
	if err != nil {
		slog.Error("dump pre-stop OVS conntrack failed", "err", err)

		return nil, fmt.Errorf("dump pre-stop OVS conntrack: %w", err)
	}

	tuples, err := findCTTuples(
		dump,
		"198.51.100.2",
		wantNATIP.String(),
		dstPort,
		baseSrc,
		ctFlushActiveConns,
	)
	if err != nil {
		return nil, fmt.Errorf("baseline pre-stop zone-4 conntrack: %w", err)
	}

	slog.Info(
		"captured pre-stop zone-4 conntrack tuples",
		"count",
		len(tuples),
		"nat_ip",
		wantNATIP,
	)

	return tuples, nil
}

func runOfflineLeaseTransition(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	pool *runner.ActiveTCPHandle,
	initialIP netip.Addr,
	rotatedIP netip.Addr,
	rotatedPrefix netip.Prefix,
	timing ctFlushIsoTiming,
) error {
	if err := gatewayClient.StopDaemon(ctx); err != nil {
		slog.Error("stop mwan-daemon for offline lease change failed", "err", err)

		return fmt.Errorf("stop mwan-daemon: %w", err)
	}

	daemonStopped := true
	defer func() {
		if !daemonStopped {
			return
		}

		recoverCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			ctFlushOfflineRestartTimeout,
		)
		defer cancel()

		if err := gatewayClient.RestartDaemon(recoverCtx); err != nil {
			slog.Error("restore mwan-daemon after offline transition failure failed", "err", err)
		}
	}()

	if err := verifyOfflineTCPAlive(ctx, pool, initialIP); err != nil {
		return err
	}

	host.SetDHCPv4ClientIP(rotatedIP)
	host.SetDHCPv6Prefix(rotatedPrefix)

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("start mwan-daemon after offline lease change failed", "err", err)

		return fmt.Errorf("start mwan-daemon after offline lease change: %w", err)
	}

	daemonStopped = false

	waitCtx, cancel := context.WithTimeout(ctx, leaseChangeWaitTimeout)
	defer cancel()

	if err := host.WaitDHCPv4ClientIP(waitCtx, rotatedIP); err != nil {
		slog.Error("startup DHCPv4 acquisition failed", "want_ip", rotatedIP, "err", err)

		return fmt.Errorf("wait startup DHCPv4 ACK for %s: %w", rotatedIP, err)
	}

	if err := host.WaitDHCPv6Prefix(waitCtx, rotatedPrefix); err != nil {
		slog.Error("startup DHCPv6-PD acquisition failed", "want_prefix", rotatedPrefix, "err", err)

		return fmt.Errorf("wait startup DHCPv6 REPLY for %s: %w", rotatedPrefix, err)
	}

	if err := gatewayClient.WaitHealthy(waitCtx); err != nil {
		slog.Error("gateway did not become healthy after offline startup", "err", err)

		return fmt.Errorf("wait healthy after offline startup: %w", err)
	}

	return waitZone4SNATFlow(ctx, gatewayClient, rotatedIP, timing)
}

func verifyOfflineTCPAlive(
	ctx context.Context,
	pool *runner.ActiveTCPHandle,
	wantSrcIP netip.Addr,
) error {
	report, err := pool.ProbeEcho(ctx)
	if err != nil {
		slog.Error("probe active TCP while mwan-daemon stopped failed", "err", err)

		return fmt.Errorf("probe active TCP while mwan-daemon stopped: %w", err)
	}

	if report.Succeeded < ctFlushActiveConns || report.Failed > 0 {
		slog.Error(
			"active TCP dropped while mwan-daemon was stopped",
			"succeeded",
			report.Succeeded,
			"failed",
			report.Failed,
			"err",
			errCTFlushOfflineTCPDropped,
		)

		return fmt.Errorf(
			"%w: succeeded=%d failed=%d want=%d",
			errCTFlushOfflineTCPDropped,
			report.Succeeded,
			report.Failed,
			ctFlushActiveConns,
		)
	}

	for _, addr := range report.ObservedSrcIPs {
		if addr != wantSrcIP {
			slog.Error(
				"offline TCP observed unexpected NAT source IP",
				"got",
				addr,
				"want",
				wantSrcIP,
				"err",
				errCTFlushOfflineTCPDropped,
			)

			return fmt.Errorf("%w: got %s want %s", errCTFlushOfflineTCPDropped, addr, wantSrcIP)
		}
	}

	slog.Info(
		"verified active TCP stayed alive while mwan-daemon was stopped",
		"connections",
		report.Succeeded,
		"nat_ip",
		wantSrcIP,
	)

	return nil
}

func waitZone4TuplesFlushed(
	ctx context.Context,
	gatewayClient runner.Gateway,
	preTuples []string,
	timing ctFlushIsoTiming,
) error {
	waitLimit := ctFlushOfflineFlushWaitLimit
	if timing.waitTimeout > 0 && timing.waitTimeout < waitLimit {
		waitLimit = timing.waitTimeout
	}

	pollPeriod := timing.pollInterval
	if pollPeriod <= 0 {
		pollPeriod = ctFlushFlowPollInterval
	}

	waitCtx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()

	for {
		dump, err := gatewayClient.DumpConntrack(waitCtx)
		if err == nil {
			surviving := countSurvivingTuples(dump, preTuples)
			if surviving == 0 {
				break
			}
		}

		if waitErr := timing.wait(waitCtx, pollPeriod); waitErr != nil {
			slog.Error(
				"stale zone-4 conntrack tuples survived offline lease change on startup",
				"dump_err",
				err,
				"err",
				errCTFlushOfflineTupleSurvived,
			)

			return fmt.Errorf("%w: %w", errCTFlushOfflineTupleSurvived, waitErr)
		}
	}

	slog.Info(
		"verified startup NXT_CT_FLUSH cleared all stale zone-4 tuples",
		"flushed",
		len(preTuples),
	)

	return nil
}

func countSurvivingTuples(dump string, tuples []string) int {
	surviving := 0

	for _, tuple := range tuples {
		if strings.Contains(dump, tuple) {
			surviving++
		}
	}

	return surviving
}
