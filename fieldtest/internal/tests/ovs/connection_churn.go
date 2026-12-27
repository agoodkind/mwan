package ovs

// High-rate TCP connection churn and shared-IPv4 NAT port uniqueness scenario
// (MWAN-771, covering U7 and U9 from the BlueField-2 test plan). It runs 2,048
// concurrent short-lived TCP connections across isp-a (203.0.113.10) while both
// ISPs are healthy, fails isp-a health probes, verifies 2,048 new churn
// connections shift cleanly to isp-b (198.51.101.10) with unique concurrent NAT
// ports and zero private-IP leaks, and then verifies steady-state dual-stack
// streams on isp-b with zero packet loss, >= 90% OVS-DOCA hardware offload, and
// zero BGP default route withdrawal at MTU 1500 and 1600.
//
// Example:
//
//	Running connection-churn-nat-ports dials 2048 concurrent TCP connections
//	from probe (10.0.0.2) to 198.51.103.2:48100 in isp-a, fails isp-a health
//	probes, and dials 2048 concurrent TCP connections to 198.51.103.2:48101
//	in isp-b before running steady-state dual-stack streams on isp-b.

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
	connectionChurnNATPortsID = "connection-churn-nat-ports"

	churnConnections    = 2048
	churnConcurrency    = 32
	churnMinUniquePorts = 32
	churnDialTimeout    = 5 * time.Second
	churnPayloadBytes   = 32

	portChurnISPAV4 = 48100
	portChurnISPBV4 = 48101

	portChurnStreamProbeV4   = 46501
	portChurnStreamISPV4     = 47501
	portChurnStreamProbeV6   = 46502
	portChurnStreamISPV6     = 47502
	portChurnStreamProbeV6In = 46503
	portChurnStreamISPV6In   = 47503
)

var (
	errChurnIncomplete = errors.New("TCP churn did not complete all connections cleanly")
	errChurnNATLeak    = errors.New("TCP churn observed private source IP or wrong NAT IP")
	errChurnCollision  = errors.New("TCP churn observed concurrent NAT (srcIP, srcPort) collision")
	errChurnLowPorts   = errors.New("TCP churn observed fewer unique NAT ports than required")
)

// ConnectionChurnNATPorts returns the
// connection-churn-nat-ports scenario definition
// (MWAN-771).
//
// Callstack: cli > tests > [connection-churn-nat-ports]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - multiISPPorts (multi_isp.go)
//   - newConnectionChurnAction (connection_churn.go)
//
// What it does:
//  1. Installs the two-ISP primary/backup OVS-DOCA
//     config with shared public NAT44 addresses
//     203.0.113.10 (isp-a) and 198.51.101.10 (isp-b).
//  2. Runs 2,048 concurrent short-lived TCP
//     connections over isp-a, verifies NAT IP and
//     concurrent port uniqueness, fails isp-a
//     health targets, and verifies 2,048 new churn
//     connections shift cleanly to isp-b.
//  3. Verifies steady-state dual-stack UDP streams
//     on isp-b with zero loss, >= 90% offload, and
//     zero BGP default route withdrawal at MTU
//     1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"connection-churn-nat-ports" and validates
//	U7 and U9 across MTU 1500 and 1600.
func ConnectionChurnNATPorts() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: connectionChurnNATPortsID,
		summary: "Run 2,048 concurrent short-lived TCP connections across isp-a failover to isp-b " +
			"verifying shared-IPv4 NAT port uniqueness and >= 90% offload",
		networkJSON: multiISPFailoverNetworkJSON,
		configTOML:  dscpVLANSteeringConfigTOML,
		birdConf:    dscpVLANSteeringBIRDConf,
		ports:       multiISPPorts(),
		streams: dualStackSpec{
			namePrefix:    "churn-isp-b-",
			sendNS:        probeNamespace,
			recvNS:        ispBNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("198.51.101.10"),
			ispV4:         netip.MustParseAddr("198.51.103.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
			ispV6:         netip.MustParseAddr("2001:db8:22::2"),
			portProbeV4:   portChurnStreamProbeV4,
			portISPV4:     portChurnStreamISPV4,
			portProbeV6:   portChurnStreamProbeV6,
			portISPV6:     portChurnStreamISPV6,
			portProbeV6In: portChurnStreamProbeV6In,
			portISPV6In:   portChurnStreamISPV6In,
		},
		action: newConnectionChurnAction(sleepWithContext),
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func newConnectionChurnAction(
	settleFn func(ctx context.Context, dur time.Duration) error,
) func(ctx context.Context, host runner.Host, gatewayClient runner.Gateway) error {
	var invocation atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if invocation.Add(1) > 1 {
			if err := restoreISPABeforePass(ctx, host, gatewayClient, settleFn); err != nil {
				return err
			}
		}

		ispASpec := tcpChurnSpecForISP(
			ispANamespace,
			netip.MustParseAddr("203.0.113.10"),
			portChurnISPAV4,
		)

		ispAReport, err := host.RunTCPChurn(ctx, ispASpec)
		if err != nil {
			slog.Error("phase 1 TCP churn on isp-a failed", "err", err)

			return fmt.Errorf("phase 1 TCP churn on isp-a: %w", err)
		}

		if err := ValidateTCPChurnReport(
			"isp-a",
			ispAReport,
			churnConnections,
			churnMinUniquePorts,
		); err != nil {
			return err
		}

		if err := setISPAHealthTargets(ctx, host, false); err != nil {
			return err
		}

		restoreNeeded := true
		defer func() {
			if restoreNeeded {
				_ = setISPAHealthTargets(context.WithoutCancel(ctx), host, true)
			}
		}()

		if err := waitProviderHealth(ctx, gatewayClient, false); err != nil {
			return err
		}

		if err := settleFn(ctx, multiISPReconcileSettle); err != nil {
			return err
		}

		ispBSpec := tcpChurnSpecForISP(
			ispBNamespace,
			netip.MustParseAddr("198.51.101.10"),
			portChurnISPBV4,
		)

		ispBReport, err := host.RunTCPChurn(ctx, ispBSpec)
		if err != nil {
			slog.Error("phase 2 TCP churn on isp-b failed", "err", err)

			return fmt.Errorf("phase 2 TCP churn on isp-b: %w", err)
		}

		if err := ValidateTCPChurnReport(
			"isp-b",
			ispBReport,
			churnConnections,
			churnMinUniquePorts,
		); err != nil {
			return err
		}

		restoreNeeded = false

		return nil
	}
}

func restoreISPABeforePass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	settleFn func(ctx context.Context, dur time.Duration) error,
) error {
	if err := setISPAHealthTargets(ctx, host, true); err != nil {
		return err
	}

	if err := waitProviderHealth(ctx, gatewayClient, true); err != nil {
		slog.Error("restore isp-a before next MTU pass failed", "err", err)

		return fmt.Errorf("restore isp-a before next MTU pass: %w", err)
	}

	return settleFn(ctx, multiISPReconcileSettle)
}

func tcpChurnSpecForISP(
	recvNS string,
	expectedSrcIP netip.Addr,
	dstPort uint16,
) runner.TCPChurnSpec {
	return runner.TCPChurnSpec{
		SendNS:        probeNamespace,
		RecvNS:        recvNS,
		SrcIP:         netip.MustParseAddr("10.0.0.2"),
		Dst:           netip.AddrPortFrom(netip.MustParseAddr("198.51.103.2"), dstPort),
		ExpectedSrcIP: expectedSrcIP,
		Connections:   churnConnections,
		Concurrency:   churnConcurrency,
		DialTimeout:   churnDialTimeout,
		PayloadBytes:  churnPayloadBytes,
	}
}

// ValidateTCPChurnReport checks that every
// connection completed without errors, arrived
// with the expected public NAT IP, had zero
// private-IP leaks or concurrent port collisions,
// and observed at least minUniquePorts distinct
// public NAT ports.
//
// Callstack: cli > runner > tests > [connection-churn-nat-ports]
//
// Called by:
//
//	newConnectionChurnAction (connection_churn.go)
//
// What it does:
//  1. Rejects incomplete runs or non-zero failed
//     connections.
//  2. Rejects any private source IP leak or wrong
//     public NAT source IP.
//  3. Rejects any concurrent (srcIP, srcPort)
//     collision or insufficient unique NAT ports.
//
// Example:
//
//	2048 succeeded connections, 2048 observed
//	peers, 0 wrong/private IPs, 0 collisions, and
//	512 unique NAT ports returns nil.
func ValidateTCPChurnReport(
	phase string,
	report runner.TCPChurnReport,
	minConnections int,
	minUniquePorts int,
) error {
	if report.Attempted < minConnections || report.Succeeded < minConnections ||
		report.Failed > 0 || report.ObservedPeers < minConnections {
		slog.Error(
			"TCP churn run incomplete",
			"phase",
			phase,
			"attempted",
			report.Attempted,
			"succeeded",
			report.Succeeded,
			"failed",
			report.Failed,
			"observed_peers",
			report.ObservedPeers,
			"err",
			errChurnIncomplete,
		)

		return fmt.Errorf(
			"%w (%s): attempted=%d succeeded=%d failed=%d observed=%d want>=%d",
			errChurnIncomplete,
			phase,
			report.Attempted,
			report.Succeeded,
			report.Failed,
			report.ObservedPeers,
			minConnections,
		)
	}

	if report.WrongSrcIP > 0 || report.PrivateSrcIPLeaks > 0 {
		slog.Error(
			"TCP churn observed unexpected NAT source IP",
			"phase",
			phase,
			"wrong_src_ip",
			report.WrongSrcIP,
			"private_src_ip_leaks",
			report.PrivateSrcIPLeaks,
			"err",
			errChurnNATLeak,
		)

		return fmt.Errorf(
			"%w (%s): wrong_src_ip=%d private_leaks=%d",
			errChurnNATLeak,
			phase,
			report.WrongSrcIP,
			report.PrivateSrcIPLeaks,
		)
	}

	if report.ConcurrentCollisions > 0 {
		slog.Error(
			"TCP churn observed concurrent NAT port collision",
			"phase",
			phase,
			"collisions",
			report.ConcurrentCollisions,
			"err",
			errChurnCollision,
		)

		return fmt.Errorf(
			"%w (%s): collisions=%d",
			errChurnCollision,
			phase,
			report.ConcurrentCollisions,
		)
	}

	if report.UniqueNATPorts < minUniquePorts {
		slog.Error(
			"TCP churn observed too few unique NAT ports",
			"phase",
			phase,
			"unique_nat_ports",
			report.UniqueNATPorts,
			"min_unique_ports",
			minUniquePorts,
			"err",
			errChurnLowPorts,
		)

		return fmt.Errorf(
			"%w (%s): unique=%d want>=%d",
			errChurnLowPorts,
			phase,
			report.UniqueNATPorts,
			minUniquePorts,
		)
	}

	return nil
}
