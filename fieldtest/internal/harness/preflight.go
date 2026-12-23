package harness

// Mandatory 4-part pre-test checks verify counter freshness, 100-packet
// bidirectional IPv4+IPv6 reachability, netlink route-watcher visibility,
// and physical link speeds before any test starts.
//
// Example:
//
//	If nic0 reports 10000 Mbps while lab.json expects 25000 Mbps,
//	RunPreflight returns ErrPreflightFailed and the test does not start.

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/lab"
)

const (
	preflightFreshSamples = 2
	preflightPacketCount  = 100
)

// PreflightProbes supplies the four live or faked
// probes required by RunPreflight.
type PreflightProbes struct {
	// WaitFreshCounters waits until gateway
	// sample_sequence rises requiredIncreases times and
	// load-host port counters give fresh samples.
	WaitFreshCounters func(ctx context.Context, requiredIncreases int) error
	// SendProbePackets sends count packets in each
	// direction for both IPv4 and IPv6 and returns
	// (sent, received, err).
	SendProbePackets func(ctx context.Context, count uint64) (uint64, uint64, error)
	// WatchAndToggleRoute adds and removes the temporary
	// test route and returns all observed route events.
	WatchAndToggleRoute func(ctx context.Context, route lab.RouteSpec) ([]host.RouteEvent, error)
	// ReadLink reads carrier state and link speed in
	// Mbps for iface inside nsName.
	ReadLink func(nsName string, iface string) (host.LinkInfo, error)
}

// RunPreflight executes all four mandatory pre-test
// checks in order and stops immediately if any fails.
//
// Callstack: harness > [RunPreflight]
//
// Called by:
//
//	Runner.runPreflightStep (executor.go)
//	unit tests (harness_test.go)
//
// What it does:
//  1. Verifies every counter gives 2 fresh samples
//     (sample_sequence rising twice with deadline).
//  2. Sends 100 packets each way for IPv4 and IPv6
//     and requires every packet to arrive intact.
//  3. Adds and removes a test route and requires the
//     route watcher to observe both add and delete.
//  4. Verifies every link in lab.json is up and
//     running at its configured speed in Mbps.
//
// Example:
//
//	If only 99 of 400 probe packets arrive,
//	RunPreflight returns ErrPreflightFailed.
func RunPreflight(ctx context.Context, cfg lab.Config, probes PreflightProbes) error {
	if err := checkFreshCounters(ctx, probes); err != nil {
		return err
	}

	if err := checkProbePackets(ctx, probes); err != nil {
		return err
	}

	if err := checkRouteWatcher(ctx, cfg.LoadHost.TestRoute, probes); err != nil {
		return err
	}

	return checkLinkSpeeds(cfg, probes)
}

func checkFreshCounters(ctx context.Context, probes PreflightProbes) error {
	if probes.WaitFreshCounters == nil {
		slog.Error("preflight counter probe missing", "err", ErrPreflightFailed)

		return fmt.Errorf("%w: fresh counter probe is not configured", ErrPreflightFailed)
	}

	if err := probes.WaitFreshCounters(ctx, preflightFreshSamples); err != nil {
		slog.Error("preflight fresh counter check failed", "err", err)

		return fmt.Errorf("%w: fresh counters: %w", ErrPreflightFailed, err)
	}

	return nil
}

func checkProbePackets(ctx context.Context, probes PreflightProbes) error {
	if probes.SendProbePackets == nil {
		slog.Error("preflight packet probe missing", "err", ErrPreflightFailed)

		return fmt.Errorf("%w: probe packet sender is not configured", ErrPreflightFailed)
	}

	sent, received, err := probes.SendProbePackets(ctx, preflightPacketCount)
	if err != nil {
		slog.Error("preflight packet probe failed", "err", err)

		return fmt.Errorf("%w: probe packets: %w", ErrPreflightFailed, err)
	}

	if sent == 0 || received != sent {
		slog.Error(
			"preflight packet count mismatch",
			"sent",
			sent,
			"received",
			received,
			"err",
			ErrPreflightFailed,
		)

		return fmt.Errorf(
			"%w: probe packets sent=%d received=%d",
			ErrPreflightFailed,
			sent,
			received,
		)
	}

	return nil
}

func checkRouteWatcher(ctx context.Context, route lab.RouteSpec, probes PreflightProbes) error {
	if probes.WatchAndToggleRoute == nil {
		slog.Error("preflight route watcher probe missing", "err", ErrPreflightFailed)

		return fmt.Errorf("%w: route watcher probe is not configured", ErrPreflightFailed)
	}

	events, err := probes.WatchAndToggleRoute(ctx, route)
	if err != nil {
		slog.Error("preflight route watcher failed", "err", err)

		return fmt.Errorf("%w: route watcher: %w", ErrPreflightFailed, err)
	}

	sawAdd := false
	sawDel := false

	for _, event := range events {
		if event.Added {
			sawAdd = true
		}

		if event.Deleted {
			sawDel = true
		}
	}

	if !sawAdd || !sawDel {
		slog.Error(
			"preflight route watcher missed event",
			"saw_add",
			sawAdd,
			"saw_del",
			sawDel,
			"err",
			ErrPreflightFailed,
		)

		return fmt.Errorf(
			"%w: route watcher saw_add=%t saw_del=%t",
			ErrPreflightFailed,
			sawAdd,
			sawDel,
		)
	}

	return nil
}

func checkLinkSpeeds(cfg lab.Config, probes PreflightProbes) error {
	if probes.ReadLink == nil {
		slog.Error("preflight link speed probe missing", "err", ErrPreflightFailed)

		return fmt.Errorf("%w: link speed probe is not configured", ErrPreflightFailed)
	}

	ports := []lab.NamespacePort{cfg.LoadHost.Probe, cfg.LoadHost.ISP}
	for _, port := range ports {
		info, err := probes.ReadLink(port.Namespace, port.Interface)
		if err != nil {
			slog.Error(
				"preflight read link failed",
				"ns",
				port.Namespace,
				"iface",
				port.Interface,
				"err",
				err,
			)

			return fmt.Errorf(
				"%w: read link %s/%s: %w",
				ErrPreflightFailed,
				port.Namespace,
				port.Interface,
				err,
			)
		}

		if !info.LinkUp || info.SpeedMbps != port.SpeedMbps {
			slog.Error(
				"preflight link speed mismatch",
				"ns",
				port.Namespace,
				"iface",
				port.Interface,
				"link_up",
				info.LinkUp,
				"got_mbps",
				info.SpeedMbps,
				"want_mbps",
				port.SpeedMbps,
				"err",
				ErrPreflightFailed,
			)

			return fmt.Errorf(
				"%w: link %s/%s up=%t speed=%d Mbps, want %d Mbps",
				ErrPreflightFailed,
				port.Namespace,
				port.Interface,
				info.LinkUp,
				info.SpeedMbps,
				port.SpeedMbps,
			)
		}
	}

	return nil
}
