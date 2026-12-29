package ovs

// Active TCP conntrack flush on IPv4 lease rotation (MWAN-748) verifies that
// mwan-daemon sends NXT_CT_FLUSH when a WAN DHCPv4 lease changes from
// 203.0.113.10 to 203.0.113.20, clearing active TCP NAT44 conntrack entries
// tied to the old public IP so stale flows stop forwarding and new TCP
// connections immediately use the new public IP with hardware offload.
//
// Example:
//
//	Running ct-flush-active-tcp-lease-change opens 8 long-lived TCP connections
//	on 203.0.113.10, rotates the DHCPv4 lease to 203.0.113.20, confirms all 8
//	old TCP sockets stop echoing with 203.0.113.10, verifies 16 new TCP
//	connections succeed with 203.0.113.20, and checks >= 90% hardware offload.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ctFlushActiveTCPLeaseChangeID = "ct-flush-active-tcp-lease-change"

	ctFlushActiveConns       = 8
	ctFlushPostChurnConns    = 16
	ctFlushPostChurnConcur   = 4
	ctFlushDialTimeout       = 5 * time.Second
	ctFlushEchoTimeout       = 2 * time.Second
	ctFlushPostPayloadBytes  = 1024
	ctFlushActiveDstPort     = 48500
	ctFlushActiveBaseSrcPort = 22500
	ctFlushPostDstPort       = 48520
	ctFlushPassPortStride    = 10
	ctFlushPassSrcStride     = 100
)

var (
	errCTFlushPreEchoFailed = errors.New("pre-rotation active TCP echo failed")
	errCTFlushPreWrongSrcIP = errors.New("pre-rotation active TCP observed unexpected source IP")
	errCTFlushStaleTCPAlive = errors.New(
		"stale active TCP connection survived DHCPv4 lease change",
	)
	errCTFlushPostTCPFailed  = errors.New("post-rotation TCP batch failed")
	errCTFlushPostWrongSrcIP = errors.New(
		"post-rotation TCP observed wrong source IP or private leak",
	)
)

// CTFlushActiveTCPLeaseChange returns the
// ct-flush-active-tcp-lease-change P0 scenario
// definition (MWAN-748).
//
// Callstack: cli > tests > [ct-flush-active-tcp-lease-change]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newLeaseRotationTest (dhcp_lease_prefix_change.go)
//   - newCTFlushActiveTCPAction (ct_flush_active_tcp.go)
//
// What it does:
//  1. Starts DHCPv4 (203.0.113.10/24) and
//     DHCPv6-PD (2001:db8:10::/48) servers in
//     namespace isp on nic1.
//  2. Opens 8 active TCP connections on
//     203.0.113.10, rotates DHCPv4 to
//     203.0.113.20, verifies all 8 stale TCP
//     sockets fail echo after NXT_CT_FLUSH, and
//     verifies 16 new TCP connections succeed on
//     203.0.113.20.
//  3. Runs post-rotation dual-stack UDP streams
//     verifying zero loss, >= 90% hardware
//     offload, and zero BGP route withdrawal.
//
// Example:
//
//	The returned Test has ID
//	"ct-flush-active-tcp-lease-change" and runs
//	at MTU 1500 and MTU 1600.
func CTFlushActiveTCPLeaseChange() runner.Test {
	return newLeaseRotationTest(
		ctFlushActiveTCPLeaseChangeID,
		"Verify NXT_CT_FLUSH clears active TCP NAT44 entries on DHCPv4 lease change",
		"ct-flushed-",
		newCTFlushActiveTCPAction(),
	)
}

func newCTFlushActiveTCPAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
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
				slog.Error("reset lease before active TCP check failed", "err", err)

				return fmt.Errorf("reset lease before active TCP check: %w", err)
			}

			if err := waitZone4SNATFlow(
				ctx,
				gatewayClient,
				initialIP,
				defaultCTFlushIsoTiming(),
			); err != nil {
				return err
			}
		}

		portOffset := passIdx * ctFlushPassPortStride
		srcOffset := passIdx * ctFlushPassSrcStride

		pool, err := openAndVerifyPreRotationTCP(
			ctx,
			host,
			initialIP,
			ctFlushActiveDstPort+portOffset,
			ctFlushActiveBaseSrcPort+srcOffset,
		)
		if err != nil {
			return err
		}

		defer func() { _ = pool.Close() }()

		if err := rotateAndWaitLease(
			ctx,
			host,
			gatewayClient,
			rotatedIP,
			rotatedPrefix,
		); err != nil {
			slog.Error("rotate lease failed", "want_ip", rotatedIP, "err", err)

			return fmt.Errorf("rotate lease to %s: %w", rotatedIP, err)
		}

		if err := waitZone4SNATFlow(
			ctx,
			gatewayClient,
			rotatedIP,
			defaultCTFlushIsoTiming(),
		); err != nil {
			return err
		}

		if err := verifyStaleTCPFlushed(ctx, pool); err != nil {
			return err
		}

		_ = pool.Close()

		return verifyPostRotationNewTCP(ctx, host, rotatedIP, ctFlushPostDstPort+portOffset)
	}
}

func openAndVerifyPreRotationTCP(
	ctx context.Context,
	host runner.Host,
	wantSrcIP netip.Addr,
	dstPort uint16,
	baseSrcPort uint16,
) (*runner.ActiveTCPHandle, error) {
	spec := runner.ActiveTCPSpec{
		SendNS:      probeNamespace,
		RecvNS:      ispNamespace,
		SrcIP:       netip.MustParseAddr("10.0.0.2"),
		Dst:         netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), dstPort),
		ListenAddr:  netip.AddrPort{},
		BaseSrcPort: baseSrcPort,
		Connections: ctFlushActiveConns,
		DialTimeout: ctFlushDialTimeout,
		IOTimeout:   ctFlushEchoTimeout,
	}

	pool, err := host.OpenActiveTCP(ctx, spec)
	if err != nil {
		slog.Error("open pre-rotation active TCP pool failed", "err", err)

		return nil, fmt.Errorf("open pre-rotation active TCP pool: %w", err)
	}

	before, err := pool.ProbeEcho(ctx)
	if err != nil {
		_ = pool.Close()
		slog.Error("probe pre-rotation active TCP failed", "err", err)

		return nil, fmt.Errorf("probe pre-rotation active TCP: %w", err)
	}

	if before.Succeeded < ctFlushActiveConns || before.Failed > 0 {
		_ = pool.Close()
		slog.Error(
			"pre-rotation active TCP echo failed",
			"succeeded",
			before.Succeeded,
			"failed",
			before.Failed,
			"err",
			errCTFlushPreEchoFailed,
		)

		return nil, fmt.Errorf(
			"%w: succeeded=%d failed=%d want=%d",
			errCTFlushPreEchoFailed,
			before.Succeeded,
			before.Failed,
			ctFlushActiveConns,
		)
	}

	if len(before.ObservedSrcIPs) < ctFlushActiveConns {
		_ = pool.Close()
		slog.Error(
			"pre-rotation active TCP missing observed peer IPs",
			"observed",
			len(before.ObservedSrcIPs),
			"err",
			errCTFlushPreWrongSrcIP,
		)

		return nil, fmt.Errorf(
			"%w: observed %d peers, want %d",
			errCTFlushPreWrongSrcIP,
			len(before.ObservedSrcIPs),
			ctFlushActiveConns,
		)
	}

	for _, addr := range before.ObservedSrcIPs {
		if addr != wantSrcIP {
			_ = pool.Close()
			slog.Error(
				"pre-rotation active TCP observed unexpected source IP",
				"got",
				addr,
				"want",
				wantSrcIP,
				"err",
				errCTFlushPreWrongSrcIP,
			)

			return nil, fmt.Errorf("%w: got %s want %s", errCTFlushPreWrongSrcIP, addr, wantSrcIP)
		}
	}

	slog.Info(
		"verified pre-rotation active TCP connections",
		"connections",
		before.Succeeded,
		"nat_ip",
		wantSrcIP,
	)

	return pool, nil
}

func verifyStaleTCPFlushed(ctx context.Context, pool *runner.ActiveTCPHandle) error {
	after, err := pool.ProbeEcho(ctx)
	if err != nil {
		slog.Error("probe post-rotation stale TCP failed", "err", err)

		return fmt.Errorf("probe post-rotation stale TCP: %w", err)
	}

	slog.Info(
		"probed stale active TCP connections after DHCPv4 rotation",
		"total",
		after.Total,
		"succeeded",
		after.Succeeded,
		"failed",
		after.Failed,
	)

	if after.Succeeded > 0 {
		slog.Error(
			"stale active TCP connections survived lease rotation",
			"survived",
			after.Succeeded,
			"total",
			after.Total,
			"err",
			errCTFlushStaleTCPAlive,
		)

		return fmt.Errorf(
			"%w: %d of %d stale TCP connections still echoed",
			errCTFlushStaleTCPAlive,
			after.Succeeded,
			after.Total,
		)
	}

	return nil
}

func verifyPostRotationNewTCP(
	ctx context.Context,
	host runner.Host,
	wantSrcIP netip.Addr,
	dstPort uint16,
) error {
	report, err := host.RunTCPChurn(
		ctx,
		runner.TCPChurnSpec{
			SendNS:        probeNamespace,
			RecvNS:        ispNamespace,
			SrcIP:         netip.MustParseAddr("10.0.0.2"),
			Dst:           netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), dstPort),
			ExpectedSrcIP: wantSrcIP,
			Connections:   ctFlushPostChurnConns,
			Concurrency:   ctFlushPostChurnConcur,
			DialTimeout:   ctFlushDialTimeout,
			PayloadBytes:  ctFlushPostPayloadBytes,
		},
	)
	if err != nil {
		slog.Error("post-rotation new TCP batch failed", "err", err)

		return fmt.Errorf("post-rotation new TCP batch: %w", err)
	}

	if report.Succeeded < ctFlushPostChurnConns || report.Failed > 0 {
		slog.Error(
			"post-rotation TCP batch incomplete",
			"succeeded",
			report.Succeeded,
			"failed",
			report.Failed,
			"err",
			errCTFlushPostTCPFailed,
		)

		return fmt.Errorf(
			"%w: succeeded=%d failed=%d want=%d",
			errCTFlushPostTCPFailed,
			report.Succeeded,
			report.Failed,
			ctFlushPostChurnConns,
		)
	}

	if report.WrongSrcIP > 0 || report.PrivateSrcIPLeaks > 0 {
		slog.Error(
			"post-rotation TCP observed wrong source IP or private leak",
			"wrong_src_ip",
			report.WrongSrcIP,
			"private_leaks",
			report.PrivateSrcIPLeaks,
			"err",
			errCTFlushPostWrongSrcIP,
		)

		return fmt.Errorf(
			"%w: wrong_src_ip=%d private_leaks=%d want=%s",
			errCTFlushPostWrongSrcIP,
			report.WrongSrcIP,
			report.PrivateSrcIPLeaks,
			wantSrcIP,
		)
	}

	slog.Info(
		"verified post-rotation new TCP connections",
		"succeeded",
		report.Succeeded,
		"nat_ip",
		wantSrcIP,
	)

	return nil
}
