package ovs

// Shared two-ISP topology, provider health polling, and phase-verification
// helpers for multi-isp-weighted-lb, multi-isp-failover, and
// multi-isp-failback (MWAN-768).
//
// Example:
//
//	multiISPPorts() builds probe, isp-parent, isp-a (VLAN 101), and isp-b
//	(VLAN 102) with both per-ISP health targets and shared remote targets
//	198.51.103.2/32 and 2001:db8:22::2/128.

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
	multiISPProbeMAC        = "00:00:5e:00:53:15"
	multiISPHealthTimeout   = 45 * time.Second
	multiISPHealthPoll      = 500 * time.Millisecond
	multiISPPhaseDuration   = 2 * time.Second
	multiISPPhaseMTU        = 1500
	multiISPReconcileSettle = 1500 * time.Millisecond
)

var (
	errProviderHealthTimeout = errors.New("provider health did not reach expected state")
	errMultiISPPhaseEmpty    = errors.New("phase verification stream received zero packets")
	errMultiISPPhaseFailed   = errors.New("phase verification stream had loss or header mismatch")
)

func multiISPPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        multiISPProbeMAC,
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

var (
	ispAHealthTargetV4 = netip.MustParsePrefix("198.51.100.2/32")
	ispAHealthTargetV6 = netip.MustParsePrefix("2001:db8:20::2/128")
)

func setISPAHealthTargets(ctx context.Context, host runner.Host, present bool) error {
	if err := setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV4, present); err != nil {
		return err
	}

	return setISPAFamilyHealthTarget(ctx, host, ispAHealthTargetV6, present)
}

func setISPAFamilyHealthTarget(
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

func waitProviderHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantISPAHealthy bool,
) error {
	return waitProviderFamilyHealth(ctx, gatewayClient, wantISPAHealthy, wantISPAHealthy)
}

func waitProviderFamilyHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantISPAV4Healthy bool,
	wantISPAV6Healthy bool,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, multiISPHealthTimeout)
	defer cancel()

	ticker := time.NewTicker(multiISPHealthPoll)
	defer ticker.Stop()

	for {
		statuses, err := gatewayClient.ProviderStatuses(waitCtx)
		if err == nil && providersMatchFamilyHealth(
			statuses,
			wantISPAV4Healthy,
			wantISPAV6Healthy,
		) {
			return nil
		}

		select {
		case <-waitCtx.Done():
			slog.Error(
				"provider health did not converge",
				"want_isp_a_v4",
				wantISPAV4Healthy,
				"want_isp_a_v6",
				wantISPAV6Healthy,
				"err",
				waitCtx.Err(),
			)

			return fmt.Errorf(
				"%w (isp-a v4=%t v6=%t, isp-b=true): %w",
				errProviderHealthTimeout,
				wantISPAV4Healthy,
				wantISPAV6Healthy,
				waitCtx.Err(),
			)
		case <-ticker.C:
		}
	}
}

func providersMatchFamilyHealth(
	statuses []runner.ProviderStatus,
	wantISPAV4Healthy bool,
	wantISPAV6Healthy bool,
) bool {
	var seenA, seenB bool
	var okA, okB bool

	for _, status := range statuses {
		switch status.Name {
		case ispANamespace:
			seenA = true
			okA = status.IPv4Healthy == wantISPAV4Healthy &&
				status.IPv6Healthy == wantISPAV6Healthy
		case ispBNamespace:
			seenB = true
			okB = status.IPv4Healthy && status.IPv6Healthy
		}
	}

	return seenA && seenB && okA && okB
}

func verifyMultiISPPhaseStreams(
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
				slog.Error(
					"multi-ISP phase stream worker panicked",
					"panic",
					rec,
					"err",
					errMultiISPPhaseFailed,
				)
				done <- outcome{reports: nil, err: errMultiISPPhaseFailed}
			}
		}()

		reports, err := host.RunStreams(ctx, streams, multiISPPhaseMTU, ready, stop)
		done <- outcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case res := <-done:
		slog.Error("multi-ISP phase streams failed before ready", "err", res.err)

		return fmt.Errorf("multi-ISP phase streams failed before ready: %w", res.err)
	case <-ctx.Done():
		close(stop)
		<-done
		slog.Error("multi-ISP phase streams canceled", "err", ctx.Err())

		return fmt.Errorf("multi-ISP phase streams canceled: %w", ctx.Err())
	}

	if err := sleepWithContext(ctx, multiISPPhaseDuration); err != nil {
		close(stop)
		<-done

		return err
	}

	close(stop)
	res := <-done
	if res.err != nil {
		slog.Error("multi-ISP phase streams failed", "err", res.err)

		return fmt.Errorf("multi-ISP phase streams: %w", res.err)
	}

	return checkMultiISPPhaseReports(res.reports)
}

func checkMultiISPPhaseReports(reports []runner.StreamReport) error {
	for _, rep := range reports {
		if rep.Received == 0 {
			slog.Error(
				"multi-ISP phase stream received zero packets",
				"stream",
				rep.Name,
				"err",
				errMultiISPPhaseEmpty,
			)

			return fmt.Errorf("%w: %s", errMultiISPPhaseEmpty, rep.Name)
		}

		if rep.Lost > 0 || rep.SendErrors > 0 ||
			rep.WrongSrc > 0 || rep.WrongDst > 0 || rep.WrongTTL > 0 {
			slog.Error(
				"multi-ISP phase stream verification failed",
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
				errMultiISPPhaseFailed,
			)

			return fmt.Errorf(
				"%w: %s lost=%d send_err=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d",
				errMultiISPPhaseFailed,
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
