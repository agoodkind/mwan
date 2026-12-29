package ovs

// Live DHCPv4 lease change and DHCPv6-PD prefix change scenario (MWAN-713)
// verifies that mwan-daemon updates OVS NAT44 and NPTv6 hardware-offloaded
// flows when the ISP rotates the IPv4 lease (203.0.113.10 -> 203.0.113.20)
// and delegated IPv6 prefix (2001:db8:10::/48 -> 2001:db8:11::/48).
//
// Example:
//
//	Running dhcp-lease-prefix-change verifies dual-stack UDP translation on
//	203.0.113.10 and 2001:db8:10::/48, rotates both servers to 203.0.113.20
//	and 2001:db8:11::/48, waits for renewal, and verifies zero packet loss
//	with >= 90% OVS-DOCA hardware offload at MTU 1500 and 1600.

import (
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

//go:embed configs/dhcp_lease_prefix_change_network.json
var dhcpLeasePrefixChangeNetworkJSON []byte

const (
	dhcpLeasePrefixChangeID = "dhcp-lease-prefix-change"

	leaseChangeDHCPv4Duration = 12 * time.Second
	leaseChangeDHCPv4Prefix   = 24
	leaseChangeDHCPv6T1       = 6 * time.Second
	leaseChangeDHCPv6T2       = 10 * time.Second
	leaseChangeDHCPv6PrefLT   = 16 * time.Second
	leaseChangeDHCPv6ValidLT  = 20 * time.Second

	leaseChangePhase1Duration  = 2 * time.Second
	leaseChangePhase1MTU       = 1500
	leaseChangeReconcileSettle = 2 * time.Second
	leaseChangeWaitTimeout     = 45 * time.Second

	portLeaseP1ProbeV4   = 41921
	portLeaseP1ISPV4     = 42921
	portLeaseP1ProbeV6   = 41922
	portLeaseP1ISPV6     = 42922
	portLeaseP1ProbeV6In = 41923
	portLeaseP1ISPV6In   = 42923

	portLeaseP2ProbeV4   = 41911
	portLeaseP2ISPV4     = 42911
	portLeaseP2ProbeV6   = 41912
	portLeaseP2ISPV6     = 42912
	portLeaseP2ProbeV6In = 41913
	portLeaseP2ISPV6In   = 42913
)

var (
	errPhase1StreamEmpty  = errors.New("pre-rotation stream received zero packets")
	errPhase1StreamFailed = errors.New("pre-rotation stream had packet loss or header mismatch")
)

func dhcpv6ISPServerDUID() []byte {
	return []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}
}

// DHCPLeasePrefixChange returns the
// dhcp-lease-prefix-change scenario definition
// (MWAN-713).
//
// Callstack: cli > tests > [dhcp-lease-prefix-change]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - dhcpLeasePrefixChangePorts (dhcp_lease_prefix_change.go)
//   - newDHCPLeasePrefixChangeAction (dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Starts pure-Go DHCPv4 (203.0.113.10/24) and
//     DHCPv6-PD (2001:db8:10::/48) responders in
//     namespace isp on nic1.
//  2. Verifies pre-rotation dual-stack UDP
//     translation, rotates both servers to
//     203.0.113.20/24 and 2001:db8:11::/48, and
//     waits for mwan-daemon to renew both.
//  3. Runs post-rotation dual-stack UDP streams
//     and verifies zero loss and >= 90% OVS-DOCA
//     hardware offload at MTU 1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"dhcp-lease-prefix-change" and exercises live
//	NAT44 and NPTv6 rebinding at MTU 1500 and 1600.
func DHCPLeasePrefixChange() runner.Test {
	return newLeaseRotationTest(
		dhcpLeasePrefixChangeID,
		"Rotate live IPv4 DHCP lease and IPv6 DHCPv6-PD prefix and verify NAT44/NPTv6 offload",
		"rotated-",
		newDHCPLeasePrefixChangeAction(),
	)
}

func newLeaseRotationTest(
	testID string,
	summary string,
	streamPrefix string,
	action func(ctx context.Context, host runner.Host, gw runner.Gateway) error,
) runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          testID,
		summary:     summary,
		networkJSON: dhcpLeasePrefixChangeNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       dhcpLeasePrefixChangePorts(),
		streams: dualStackSpec{
			namePrefix:    streamPrefix,
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.20"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portLeaseP2ProbeV4,
			portISPV4:     portLeaseP2ISPV4,
			portProbeV6:   portLeaseP2ProbeV6,
			portISPV6:     portLeaseP2ISPV6,
			portProbeV6In: portLeaseP2ProbeV6In,
			portISPV6In:   portLeaseP2ISPV6In,
		},
		action: action,
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true
	testCase.DHCPv4Server = &runner.DHCPv4ServerSpec{
		Namespace:     ispNamespace,
		Link:          linkISPNIC,
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.10"),
		PrefixLen:     leaseChangeDHCPv4Prefix,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: leaseChangeDHCPv4Duration,
		InitialDelay:  0,
	}
	testCase.DHCPv6Server = &runner.DHCPv6ServerSpec{
		Namespace:         ispNamespace,
		Link:              linkISPNIC,
		ServerDUID:        dhcpv6ISPServerDUID(),
		DelegatedPrefix:   netip.MustParsePrefix("2001:db8:10::/48"),
		T1:                leaseChangeDHCPv6T1,
		T2:                leaseChangeDHCPv6T2,
		PreferredLifetime: leaseChangeDHCPv6PrefLT,
		ValidLifetime:     leaseChangeDHCPv6ValidLT,
	}

	return testCase
}

func dhcpLeasePrefixChangePorts() []runner.HostPort {
	ports := speedGatewayPorts()
	for idx := range ports {
		if ports[idx].Namespace == ispNamespace && ports[idx].Link == linkISPNIC {
			ports[idx].Routes = append(
				ports[idx].Routes,
				runner.HostRoute{
					Dst: netip.MustParsePrefix("2001:db8:11::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			)
		}
	}

	return ports
}

func phase1LeaseStreams() []runner.Stream {
	return dualStackStreams(dualStackSpec{
		namePrefix:    "initial-",
		sendNS:        probeNamespace,
		recvNS:        ispNamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		ispV4:         netip.MustParseAddr("198.51.100.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		ispV6:         netip.MustParseAddr("2001:db8:20::2"),
		portProbeV4:   portLeaseP1ProbeV4,
		portISPV4:     portLeaseP1ISPV4,
		portProbeV6:   portLeaseP1ProbeV6,
		portISPV6:     portLeaseP1ISPV6,
		portProbeV6In: portLeaseP1ProbeV6In,
		portISPV6In:   portLeaseP1ISPV6In,
	})
}

func newDHCPLeasePrefixChangeAction() func(
	ctx context.Context,
	host runner.Host,
	gw runner.Gateway,
) error {
	var invocation atomic.Uint64

	initialIP := netip.MustParseAddr("203.0.113.10")
	rotatedIP := netip.MustParseAddr("203.0.113.20")
	initialPrefix := netip.MustParsePrefix("2001:db8:10::/48")
	rotatedPrefix := netip.MustParsePrefix("2001:db8:11::/48")

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if invocation.Add(1) > 1 {
			if err := rotateAndWaitLease(
				ctx,
				host,
				gatewayClient,
				initialIP,
				initialPrefix,
			); err != nil {
				slog.Error("reset lease before phase 1 failed", "err", err)

				return fmt.Errorf("reset lease before phase 1: %w", err)
			}

			if err := sleepWithContext(ctx, leaseChangeReconcileSettle); err != nil {
				return err
			}
		}

		if err := verifyPhase1Streams(ctx, host); err != nil {
			return err
		}

		if err := rotateAndWaitLease(
			ctx,
			host,
			gatewayClient,
			rotatedIP,
			rotatedPrefix,
		); err != nil {
			slog.Error(
				"rotate lease failed",
				"want_ip",
				rotatedIP,
				"want_prefix",
				rotatedPrefix,
				"err",
				err,
			)

			return fmt.Errorf("rotate lease to %s and %s: %w", rotatedIP, rotatedPrefix, err)
		}

		return nil
	}
}

func rotateAndWaitLease(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	wantIP netip.Addr,
	wantPrefix netip.Prefix,
) error {
	host.SetDHCPv4ClientIP(wantIP)
	host.SetDHCPv6Prefix(wantPrefix)

	waitCtx, cancel := context.WithTimeout(ctx, leaseChangeWaitTimeout)
	defer cancel()

	if err := host.WaitDHCPv4ClientIP(waitCtx, wantIP); err != nil {
		slog.Error("DHCPv4 rotation did not complete", "want_ip", wantIP, "err", err)

		return fmt.Errorf("wait DHCPv4 ACK for %s: %w", wantIP, err)
	}

	if err := host.WaitDHCPv6Prefix(waitCtx, wantPrefix); err != nil {
		slog.Error("DHCPv6-PD rotation did not complete", "want_prefix", wantPrefix, "err", err)

		return fmt.Errorf("wait DHCPv6 REPLY for %s: %w", wantPrefix, err)
	}

	if err := gatewayClient.WaitHealthy(waitCtx); err != nil {
		slog.Error("gateway not healthy after lease rotation", "err", err)

		return fmt.Errorf("wait healthy after rotation: %w", err)
	}

	return nil
}

func verifyPhase1Streams(ctx context.Context, host runner.Host) error {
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
					"phase 1 stream worker panicked",
					"panic",
					rec,
					"err",
					errPhase1StreamFailed,
				)
				done <- outcome{reports: nil, err: errPhase1StreamFailed}
			}
		}()

		reports, err := host.RunStreams(
			ctx,
			phase1LeaseStreams(),
			leaseChangePhase1MTU,
			ready,
			stop,
		)
		done <- outcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case res := <-done:
		slog.Error("phase 1 streams failed before ready", "err", res.err)

		return fmt.Errorf("phase 1 streams failed before ready: %w", res.err)
	case <-ctx.Done():
		close(stop)
		<-done
		slog.Error("phase 1 streams canceled", "err", ctx.Err())

		return fmt.Errorf("phase 1 streams canceled: %w", ctx.Err())
	}

	if err := sleepWithContext(ctx, leaseChangePhase1Duration); err != nil {
		close(stop)
		<-done

		return err
	}

	close(stop)
	res := <-done
	if res.err != nil {
		slog.Error("phase 1 streams failed", "err", res.err)

		return fmt.Errorf("phase 1 streams: %w", res.err)
	}

	return checkPhase1Reports(res.reports)
}

func checkPhase1Reports(reports []runner.StreamReport) error {
	for _, rep := range reports {
		if rep.Received == 0 {
			slog.Error(
				"phase 1 stream received zero packets",
				"stream",
				rep.Name,
				"err",
				errPhase1StreamEmpty,
			)

			return fmt.Errorf("%w: %s", errPhase1StreamEmpty, rep.Name)
		}

		if rep.Lost > 0 || rep.SendErrors > 0 ||
			rep.WrongSrc > 0 || rep.WrongDst > 0 || rep.WrongTTL > 0 {
			slog.Error(
				"phase 1 stream verification failed",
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
				errPhase1StreamFailed,
			)

			return fmt.Errorf(
				"%w: %s lost=%d send_err=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d",
				errPhase1StreamFailed,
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

func sleepWithContext(ctx context.Context, dur time.Duration) error {
	timer := time.NewTimer(dur)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		err := ctx.Err()
		if errors.Is(err, context.Canceled) {
			slog.Debug("wait canceled", "err", err)
		} else {
			slog.Error("wait canceled", "err", err)
		}

		return fmt.Errorf("wait canceled: %w", err)
	}
}
