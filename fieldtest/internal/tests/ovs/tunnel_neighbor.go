package ovs

// A cached drop can outlast a tunnel outage.
// The probe asks for the inner peer at
// 198.51.103.1 while the outer peer at
// 203.0.113.1 stops answering ARP. Only OVS
// can restore delivery during the daemon stop.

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
	tunnelRecoveryID     = "ovs-tunnel-neighbor-recovery"
	tunnelProbeIP        = "10.0.0.2"
	tunnelProbeMAC       = "00:00:5e:00:53:11"
	tunnelInnerPeer      = "198.51.103.1"
	tunnelOuterPeer      = "203.0.113.1"
	tunnelRecoveryWindow = 10 * time.Second
	tunnelProbeInterval  = 100 * time.Millisecond
)

var (
	errTunnelRestart  = errors.New("mwan-daemon restarted during the tunnel probe")
	errTunnelControls = errors.New("the test requires ARP and tunnel controls")
	errTunnelForeign  = errors.New("refusing to flush unrelated tunnel neighbors")
	errTunnelMiss     = errors.New("OVS did not cache a drop for the unresolved tunnel peer")
	errTunnelLearn    = errors.New("OVS did not learn the restored peer address")
	errTunnelStuck    = errors.New("OVS still drops the tunnel probe after learning the peer")
	errTunnelDelivery = errors.New("the tunnel did not resume delivery after learning the peer")
	errTunnelCounters = errors.New("the VXLAN receive counter reset during the probe")
)

type tunnelHost interface {
	SuspendARP(ctx context.Context, namespace, link string) (runner.Undo, error)
	SendARPRequest(ctx context.Context, namespace, link string, source, target netip.Addr) error
	LinkCounters(namespace, link string) (runner.LinkStats, error)
}

type tunnelGateway interface {
	WithTunnelMonitor(
		ctx context.Context,
		probe func(runner.TunnelMonitor) error,
	) error
}

// TunnelNeighborRecovery checks whether OVS
// restores delivery after a tunnel outage.
//
// The probe runs while mwan-daemon stays
// stopped. The runner then measures steady
// traffic and hardware offload.
//
// Example:
//
//	OVS replaces a cached ARP drop with VXLAN
//	output when it learns the peer address.
func TunnelNeighborRecovery() runner.Test {
	testCase := Table0RefreshTunnel()
	testCase.ID = tunnelRecoveryID
	testCase.Summary = "Verify OVS restores VXLAN delivery after learning a missing peer while mwan-daemon is stopped"
	testCase.Action = withPortMTU(testCase.Gateway, checkTunnelRecovery)
	testCase.WatchAfterAction = true
	testCase.Offload.MinTable0RefreshDelta = 0

	return testCase
}

func tunnelError(operation string, err error) error {
	slog.Error("Tunnel probe failed", "operation", operation, "err", err)

	return fmt.Errorf("%s: %w", operation, err)
}

// Keep both errors if a second check or the
// cleanup fails after a probe failure.
func tunnelResult(probeErr, followupErr error) error {
	if followupErr == nil {
		return probeErr
	}

	slog.Error("Tunnel verification or cleanup failed", "err", followupErr)

	return errors.Join(probeErr, followupErr)
}

// Defer recovery even if the probe panics.
// Return both errors once recovery finishes.
func withTunnelCleanup(probe, cleanup func() error) error {
	var result error

	func() {
		defer func() {
			result = tunnelResult(result, cleanup())
		}()

		result = probe()
	}()

	return result
}

func restartTunnelDaemon(ctx context.Context, gateway runner.Gateway) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), selectWatchRestoreTimeout)
	defer cancel()

	if err := gateway.RestartDaemon(cleanup); err != nil {
		return tunnelError("restart mwan-daemon", err)
	}

	if err := gateway.WaitHealthy(cleanup); err != nil {
		return tunnelError("wait for mwan-daemon health", err)
	}

	return nil
}

// The probe must finish before the daemon can
// refresh any rule in response to the outage.
func checkTunnelRecovery(ctx context.Context, host runner.Host, gateway runner.Gateway) error {
	peer, ok := host.(tunnelHost)
	if !ok {
		return errTunnelControls
	}

	control, supported := gateway.(tunnelGateway)
	if !supported {
		return errTunnelControls
	}

	err := control.WithTunnelMonitor(
		ctx,
		func(monitor runner.TunnelMonitor) error {
			if err := gateway.StopDaemon(ctx); err != nil {
				return tunnelError("stop mwan-daemon", err)
			}

			return withTunnelCleanup(
				func() error { return probeWhileStopped(ctx, peer, monitor) },
				func() error { return restartTunnelDaemon(ctx, gateway) },
			)
		},
	)
	if err != nil {
		return tunnelError("monitor tunnel recovery", err)
	}

	return nil
}

// The runner samples through the restart. Only
// the outage must exclude controller refreshes.
func probeWhileStopped(ctx context.Context, host tunnelHost, monitor runner.TunnelMonitor) error {
	before, err := monitor.StoppedSince()
	if err != nil {
		return tunnelError("confirm mwan-daemon stopped", err)
	}

	probeErr := exerciseTunnel(ctx, host, monitor)
	after, err := monitor.StoppedSince()
	if err != nil {
		return tunnelResult(probeErr, tunnelError("confirm mwan-daemon stayed inactive", err))
	}

	if before != after {
		return tunnelResult(probeErr, errTunnelRestart)
	}

	slog.Info("mwan-daemon stayed inactive throughout the tunnel probe")

	return probeErr
}

func exerciseTunnel(ctx context.Context, host tunnelHost, monitor runner.TunnelMonitor) error {
	restore, err := host.SuspendARP(ctx, ispNamespace, linkISPNIC)
	if err != nil {
		return tunnelError("suspend tunnel peer replies", err)
	}

	return withTunnelCleanup(
		func() error {
			if err := probeWhileSilent(ctx, host, monitor); err != nil {
				return err
			}

			if err := restore(ctx); err != nil {
				return err
			}

			restore = nil

			return probeTunnel(ctx, host, monitor, true)
		},
		func() error {
			if restore == nil {
				return nil
			}

			return restore(context.WithoutCancel(ctx))
		},
	)
}

func probeWhileSilent(ctx context.Context, host tunnelHost, monitor runner.TunnelMonitor) error {
	neighbors, err := monitor.Neighbors()
	if err != nil {
		return tunnelError("read tunnel neighbors before flush", err)
	}

	if err := checkTunnelScope(neighbors); err != nil {
		return err
	}

	if err := monitor.FlushNeighbors(); err != nil {
		return tunnelError("flush tunnel neighbors", err)
	}

	return probeTunnel(ctx, host, monitor, false)
}

// OVS can only flush its entire neighbor cache.
// Reject entries outside the fixture and any
// permanent entries before requesting a flush.
func checkTunnelScope(raw string) error {
	if !strings.HasPrefix(raw, "IP ") {
		return errTunnelForeign
	}

	for line := range strings.Lines(raw) {
		if strings.HasPrefix(line, "IP ") || strings.HasPrefix(line, "===") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] != ovsBridgeNameMWAN {
			return tunnelError(strings.TrimSpace(line), errTunnelForeign)
		}

		probe := (fields[0] == tunnelProbeIP || fields[0] == "fd00:10::2") &&
			fields[1] == tunnelProbeMAC
		peer := (fields[0] == tunnelOuterPeer || fields[0] == "2001:db8:30::ffff") &&
			fields[1] == table0TunnelInitialMAC
		if !probe && !peer {
			return tunnelError(strings.TrimSpace(line), errTunnelForeign)
		}
	}

	return nil
}

func tunnelPeerLearned(raw string) bool {
	for line := range strings.Lines(raw) {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == tunnelOuterPeer &&
			fields[1] == table0TunnelInitialMAC && fields[2] == ovsBridgeNameMWAN {
			return true
		}
	}

	return false
}

func tunnelProbeAction(dump string) string {
	for line := range strings.Lines(dump) {
		if !strings.Contains(line, "in_port(p1)") ||
			!strings.Contains(line, "arp(") ||
			(!strings.Contains(line, "tip="+tunnelInnerPeer+",") &&
				!strings.Contains(line, "tip="+tunnelInnerPeer+"/255.255.255.255,")) {
			continue
		}

		_, action, ok := strings.Cut(line, "actions:")
		if ok && strings.Contains(line, "packets:") && !strings.Contains(line, "packets:0,") {
			return strings.TrimSpace(action)
		}
	}

	return ""
}

type tunnelSample struct {
	neighbors string
	action    string
	received  uint64
	learned   bool
}

func readTunnelSample(
	host tunnelHost,
	monitor runner.TunnelMonitor,
	before uint64,
) (tunnelSample, error) {
	neighbors, err := monitor.Neighbors()
	if err != nil {
		return tunnelSample{}, tunnelError("read tunnel neighbors", err)
	}

	flows, err := monitor.Flows()
	if err != nil {
		return tunnelSample{}, tunnelError("read OVS flows", err)
	}

	after, err := host.LinkCounters(ispNamespace, table0VXLANLink)
	if err != nil {
		return tunnelSample{}, tunnelError("read VXLAN receive counter", err)
	}

	if after.RxPackets < before {
		return tunnelSample{}, errTunnelCounters
	}

	return tunnelSample{
		neighbors: neighbors,
		action:    tunnelProbeAction(flows),
		received:  after.RxPackets - before,
		learned:   tunnelPeerLearned(neighbors),
	}, nil
}

func (sample tunnelSample) matches(recoverPeer bool, sent int) bool {
	if recoverPeer {
		return sample.learned && strings.Contains(sample.action, "tnl_push(") && sample.received > 0
	}

	return sent > 1 && !sample.learned && strings.HasPrefix(sample.action, "drop") &&
		sample.received == 0
}

func (sample tunnelSample) timeout(recoverPeer bool, sent int) error {
	var cause error

	switch {
	case !recoverPeer:
		cause = errTunnelMiss
	case !sample.learned:
		cause = errTunnelLearn
	case strings.HasPrefix(sample.action, "drop"):
		cause = errTunnelStuck
	default:
		cause = errTunnelDelivery
	}

	slog.Error("Tunnel probe timed out", "sent", sent, "received", sample.received, "err", cause)

	return fmt.Errorf(
		"%w: sent=%d received=%d learned=%t action=%q neighbors=%q",
		cause,
		sent,
		sample.received,
		sample.learned,
		sample.action,
		sample.neighbors,
	)
}

func probeTunnel(
	ctx context.Context,
	host tunnelHost,
	monitor runner.TunnelMonitor,
	recoverPeer bool,
) error {
	before, err := host.LinkCounters(ispNamespace, table0VXLANLink)
	if err != nil {
		return tunnelError("read initial VXLAN receive counter", err)
	}

	timeout, cancel := context.WithTimeout(ctx, tunnelRecoveryWindow)
	defer cancel()

	ticker := time.NewTicker(tunnelProbeInterval)
	defer ticker.Stop()

	source := netip.MustParseAddr(tunnelProbeIP)
	target := netip.MustParseAddr(tunnelInnerPeer)
	var sample tunnelSample
	sent := 0

	for {
		if err := host.SendARPRequest(
			ctx,
			probeNamespace,
			linkProbeNIC,
			source,
			target,
		); err != nil {
			return tunnelError("send tunnel probe", err)
		}

		sent++
		// Wait for a complete cache sweep after the repeated request.
		// Otherwise the initial installation can race the announcement.
		if !recoverPeer && sent == 2 {
			if err := monitor.WaitForSweep(); err != nil {
				return tunnelError("wait for OVS revalidation", err)
			}
		}

		sample, err = readTunnelSample(host, monitor, before.RxPackets)
		if err != nil {
			return err
		}

		if sample.matches(recoverPeer, sent) {
			break
		}

		select {
		case <-ticker.C:
		case <-timeout.Done():
			if err := ctx.Err(); err != nil {
				return tunnelError("wait for tunnel probe", err)
			}

			return sample.timeout(recoverPeer, sent)
		}
	}

	slog.Info(
		"VXLAN probe",
		"learned",
		sample.learned,
		"action",
		sample.action,
		"sent",
		sent,
		"received",
		sample.received,
	)

	return nil
}
