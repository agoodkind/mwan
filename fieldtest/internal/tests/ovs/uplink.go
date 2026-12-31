package ovs

// This test isolates the multiport manager bug
// (MWAN-885). The card sends probes from its
// internal Sub-Function. Both isolated host ports
// answer the same addresses so only the watched
// link determines which cable OVS uses.
// For example, disabling p0 should redirect all
// probes for 10.0.0.98 to p1 until p0 recovers.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_fast_failover_watch_port_network.json
var watchPhysicalNetwork []byte

const (
	watchPhysicalID     = "ovs-fast-failover-watch-port"
	watchPhysicalSource = "enp3s0f1s0"
	watchPhysicalInput  = "in_port(en3f1pf1sf0)"
	watchPhysicalCount  = 64
	watchGatewayMAC     = "00:00:5e:00:53:04"
	watchSubnetBits     = 24
	watchPhysicalLSC    = "dpdk-lsc-interrupt"
)

var (
	errWatchCapability  = errors.New("gateway cannot exercise physical link changes")
	errWatchPortSetup   = errors.New("physical port must be live with link interrupts enabled")
	errWatchPortState   = errors.New("OpenFlow liveness disagrees with Linux")
	errWatchPortPath    = errors.New("physical counters do not match the expected output")
	errWatchPortOffload = errors.New("missing hardware forwarding entry for the probe")
)

type physicalWatch struct {
	primary string
	standby string
	target  netip.Addr
}

func physicalWatchCases() []physicalWatch {
	return []physicalWatch{
		{primary: phyPortLAN, standby: phyPortWAN, target: netip.MustParseAddr("10.0.0.99")},
		{primary: phyPortWAN, standby: phyPortLAN, target: netip.MustParseAddr("10.0.0.98")},
	}
}

// FastFailoverWatchPort verifies direct OpenFlow
// failover with mwan stopped (MWAN-808).
//
// Callstack: cli > tests > [watch-port]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Exercises both physical links independently.
//  2. Tests normal dual-stack forwarding after
//     the card restores both cables and routing.
//
// Example:
//
//	The primary output for 10.0.0.99 changes from
//	p1 to p0 and back as Linux disables and then
//	enables p1.
func FastFailoverWatchPort() runner.Test {
	scenario := CleanRestart()
	scenario.ID = watchPhysicalID
	scenario.Summary = "Verify hardware failover and recovery when Linux disables either physical port"
	scenario.Gateway.NetworkJSON = watchPhysicalNetwork

	neighbor := runner.HostNeighbor{
		IP:  netip.MustParseAddr("10.0.0.1"),
		MAC: watchGatewayMAC,
	}

	for idx := range scenario.Ports {
		port := &scenario.Ports[idx]
		port.MAC = speedProbeMAC
		// Both isolated peers answer the probe. ARP
		// replies follow the first group, so the
		// other cable needs its own return mapping.
		port.Neighbors = append(port.Neighbors, neighbor)

		for _, test := range physicalWatchCases() {
			port.Addrs = append(port.Addrs, netip.PrefixFrom(test.target, watchSubnetBits))
		}
	}

	scenario.Action = withPortMTU(scenario.Gateway, watchPhysicalPorts)
	scenario.ActionBeforeTraffic = true
	scenario.WatchAfterAction = true

	return scenario
}

func watchPhysicalPorts(ctx context.Context, _ runner.Host, gatewayClient runner.Gateway) error {
	probe, ok := gatewayClient.(runner.PhysicalLinkProbe)
	if !ok {
		return errWatchCapability
	}

	cases := physicalWatchCases()

	for _, test := range cases {
		option, err := gatewayClient.GetOVSInterfaceOption(ctx, test.primary, watchPhysicalLSC)
		if err != nil {
			slog.Error("read link interrupt setting failed", "port", test.primary, "err", err)

			return fmt.Errorf("read %s link interrupts: %w", test.primary, err)
		}

		live, err := probe.CheckPhysicalLink(ctx, ovsBridgeNameMWAN, test.primary, true)
		if err != nil {
			slog.Error("read initial port state failed", "port", test.primary, "err", err)

			return fmt.Errorf("check %s before outage: %w", test.primary, err)
		}

		if option != "true" || !live {
			slog.Error("cannot start failover test", "port", test.primary, "err", errWatchPortSetup)

			return fmt.Errorf(
				"%w: %s live=%t %s=%s",
				errWatchPortSetup,
				test.primary,
				live,
				watchPhysicalLSC,
				option,
			)
		}
	}

	exercise := func() error {
		if err := gatewayClient.StopDaemon(ctx); err != nil {
			slog.Error("stop mwan-daemon failed", "err", err)

			return fmt.Errorf("stop mwan-daemon: %w", err)
		}

		for _, test := range cases {
			if err := test.run(ctx, probe); err != nil {
				slog.Error("physical failover failed", "port", test.primary, "err", err)

				return fmt.Errorf("watch %s: %w", test.primary, err)
			}
		}

		return nil
	}

	return withPhysicalRestore(
		ctx,
		exercise,
		func(restore context.Context) error {
			return restartDaemonAction(restore, nil, gatewayClient)
		},
	)
}

// An SSH disconnect can hide a successful change.
// Register cleanup first and report both errors.
func withPhysicalRestore(
	ctx context.Context,
	exercise func() error,
	restore func(context.Context) error,
) error {
	var restoreErr error

	run := func() error {
		defer func() {
			cleanup, cancel := context.WithTimeout(
				context.WithoutCancel(ctx),
				selectWatchRestoreTimeout,
			)
			defer cancel()

			restoreErr = restore(cleanup)
		}()

		return exercise()
	}
	exerciseErr := run()
	if restoreErr != nil {
		slog.Error("restore physical failover baseline failed", "err", restoreErr)

		return errors.Join(exerciseErr, restoreErr)
	}

	return exerciseErr
}

func (test physicalWatch) run(ctx context.Context, probe runner.PhysicalLinkProbe) error {
	if err := test.checkPath(ctx, probe, "baseline", test.primary); err != nil {
		return err
	}

	return withPhysicalRestore(
		ctx,
		func() error {
			return test.setLink(ctx, probe, false)
		},
		func(restore context.Context) error {
			return test.setLink(restore, probe, true)
		},
	)
}

func (test physicalWatch) setLink(
	ctx context.Context,
	probe runner.PhysicalLinkProbe,
	linkUp bool,
) error {
	if err := probe.SetPhysicalLink(ctx, test.primary, linkUp); err != nil {
		slog.Error("change Linux link state failed", "port", test.primary, "up", linkUp, "err", err)

		return fmt.Errorf("set %s up=%t: %w", test.primary, linkUp, err)
	}

	live, err := probe.CheckPhysicalLink(ctx, ovsBridgeNameMWAN, test.primary, linkUp)
	if err != nil {
		slog.Error("check physical link failed", "port", test.primary, "err", err)

		return fmt.Errorf("check %s: %w", test.primary, err)
	}

	slog.Info(
		"physical link transition",
		"port",
		test.primary,
		"linux_up",
		linkUp,
		"openflow_live",
		live,
	)
	phase, want := "disabled", test.standby
	if linkUp {
		phase, want = "recovered", test.primary
	}

	probeErr := test.checkPath(ctx, probe, phase, want)
	if live != linkUp {
		stateErr := fmt.Errorf(
			"%w: %s Linux up=%t OpenFlow live=%t",
			errWatchPortState,
			test.primary,
			linkUp,
			live,
		)
		slog.Error("stale OpenFlow state", "err", stateErr)

		return errors.Join(stateErr, probeErr)
	}

	return probeErr
}

func (test physicalWatch) checkPath(
	ctx context.Context,
	probe runner.PhysicalLinkProbe,
	phase string,
	want string,
) error {
	ports := []string{test.primary, test.standby}
	report, err := probe.ProbePhysicalPath(
		ctx,
		watchPhysicalSource,
		test.target,
		ports,
		watchPhysicalCount,
	)
	if report.After == nil || report.Before == nil {
		slog.Error("missing wire counters", "phase", phase, "err", err)

		return errors.Join(err, errPhyPortMissing)
	}

	var evidence error

	for _, port := range ports {
		before, after, readErr := lookupPortSnapshot(report.Before, report.After, port)
		if readErr != nil {
			slog.Error("incomplete wire counters", "phase", phase, "err", readErr)

			return errors.Join(err, readErr)
		}

		sent, received, readErr := diffPhyPort(port, before, after)
		if readErr != nil {
			slog.Error("wire counters regressed", "phase", phase, "err", readErr)

			return errors.Join(err, readErr)
		}

		if (port == want && (sent < watchPhysicalCount || received < watchPhysicalCount)) ||
			(port != want && sent > watchPhysicalCount/phyControlPlaneDivisor) {
			evidence = errors.Join(
				evidence,
				fmt.Errorf(
					"%w: expected %s, %s sent %d received %d",
					errWatchPortPath,
					want,
					port,
					sent,
					received,
				),
			)
		}
	}

	slog.Info(
		"physical probe counters",
		"primary",
		test.primary,
		"phase",
		phase,
		"target",
		test.target,
		"expected_output",
		want,
		"before",
		report.Before,
		"after",
		report.After,
	)
	if !test.offloaded(report.Datapath, want) {
		evidence = errors.Join(
			evidence,
			fmt.Errorf("%w: %s via %s", errWatchPortOffload, test.target, want),
		)
	}

	if err != nil || evidence != nil {
		combined := errors.Join(err, evidence)
		slog.Error("physical probe failed", "phase", phase, "err", combined)

		return fmt.Errorf("%s: %w", phase, combined)
	}

	return nil
}

func (test physicalWatch) offloaded(raw, want string) bool {
	for line := range strings.SplitSeq(raw, "\n") {
		if !strings.Contains(line, watchPhysicalInput) ||
			!strings.Contains(line, "dst="+test.target.String()+"/") &&
				!strings.Contains(line, "dst="+test.target.String()+",") {
			continue
		}

		slog.Debug("physical probe flow", "entry", line)
		_, output, found := strings.Cut(line, "actions:")
		port, _, _ := strings.Cut(output, ",")
		if found && strings.TrimSpace(port) == want &&
			strings.Contains(
				line,
				dpFlowMarkerOffloaded,
			) && strings.Contains(line, dpFlowMarkerDOCA) {
			return true
		}
	}

	return false
}
