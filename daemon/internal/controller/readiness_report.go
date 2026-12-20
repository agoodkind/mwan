package ifmgr

// The interface manager daemon computes per-family forwarding readiness
// reports and clean-stop retention flags for the Unix readiness socket. During
// startup, pending OVS applies or health probes keep an address family
// undetermined.
//
// Example:
//
//	OVS gateway clean stop -> ipv4_stays_in_place: true, ipv6_stays_in_place: true
//	kernel gateway with stopped WAN BGP session -> ipv6_stays_in_place: false

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

var errReadinessServerPanicked = errors.New("forwarding readiness server panicked")

type initialApplyPendingReporter interface {
	InitialApplyPending() bool
}

type startupProbePendingReporter interface {
	StartupProbePending() bool
}

type bgpShutdownRetentionReporter interface {
	ProviderRoutesRetainedOnShutdown(connectionID string) (bool, bool)
}

func isInitialApplyPending(module Module) bool {
	reporter, ok := module.(initialApplyPendingReporter)

	return ok && reporter.InitialApplyPending()
}

func (d *Daemon) ovsInitialApplyPending() bool {
	return slices.ContainsFunc(d.modules, isInitialApplyPending)
}

func (d *Daemon) healthStartupProbePending() bool {
	return slices.ContainsFunc(
		d.modules,
		func(mod Module) bool {
			reporter, ok := mod.(startupProbePendingReporter)

			return ok && reporter.StartupProbePending()
		},
	)
}

// ForwardingReadinessReport returns the latest per-family readiness report.
//
// A freshly constructed Daemon reports StatusNotDetermined for both IPv4 and
// IPv6 until reconciliation determines forwarding readiness or shutdown emits
// a clean-stop report.
//
//	report := daemon.ForwardingReadinessReport()
//	readyV6 := report.IPv6 == forwardingready.StatusReady
func (d *Daemon) ForwardingReadinessReport() forwardingready.Report {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.forwardingReport
}

func (d *Daemon) setReadinessServer(srv *forwardingready.Server) {
	d.mu.Lock()
	d.readinessServer = srv
	d.mu.Unlock()
}

func (d *Daemon) setStoredForwardingReport(report forwardingready.Report) {
	d.mu.Lock()
	d.forwardingReport = report
	d.mu.Unlock()
}

func (d *Daemon) setForwardingReadinessReport(report forwardingready.Report) {
	d.mu.Lock()
	d.forwardingReport = report
	srv := d.readinessServer
	d.mu.Unlock()

	if srv != nil {
		srv.Publish(report)
	}
}

func familyReadinessStatus(ready, failed, pending bool) forwardingready.Status {
	if ready {
		return forwardingready.StatusReady
	}

	if !failed && pending {
		return forwardingready.StatusNotDetermined
	}

	return forwardingready.StatusNotReady
}

func reportFromState(state forwardingready.State) forwardingready.Report {
	return forwardingready.Report{
		IPv4:             familyReadinessStatus(state.IPv4, false, false),
		IPv6:             familyReadinessStatus(state.IPv6, false, false),
		Stopped:          false,
		IPv4StaysInPlace: false,
		IPv6StaysInPlace: false,
	}
}

type readinessRunner struct {
	server *forwardingready.Server
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func (d *Daemon) startReadinessServer(parentCtx context.Context) (*readinessRunner, error) {
	if d.cfg.ForwardingReadySocket == "" {
		return nil, nil
	}

	srv, err := forwardingready.NewServer(
		d.ForwardingReadinessReport(),
		d.cfg.ForwardingReadyTimeout,
	)
	if err != nil {
		d.log.ErrorContext(parentCtx, "create forwarding readiness server failed", "err", err)

		return nil, fmt.Errorf("create forwarding readiness server: %w", err)
	}

	readinessCtx, cancelReadiness := context.WithCancel(context.WithoutCancel(parentCtx))
	runner := &readinessRunner{
		server: srv,
		cancel: cancelReadiness,
		done:   make(chan struct{}),
		err:    nil,
	}
	d.setReadinessServer(srv)

	go func() {
		defer close(runner.done)
		defer func() {
			if recovered := recover(); recovered != nil {
				runner.err = fmt.Errorf("%w: %v", errReadinessServerPanicked, recovered)
			}
		}()

		runner.err = srv.Run(readinessCtx, d.cfg.ForwardingReadySocket)
	}()

	return runner, nil
}

func (d *Daemon) stopReadinessServer(runner *readinessRunner, cleanStop bool) {
	if runner == nil {
		return
	}

	var ipv4Stays, ipv6Stays bool
	if cleanStop {
		ipv4Stays, ipv6Stays = d.forwardingStaysInPlaceOnCleanStop()
		runner.server.PublishCleanStop(ipv4Stays, ipv6Stays)
	}

	d.setStoredForwardingReport(forwardingready.Report{
		IPv4:             forwardingready.StatusNotReady,
		IPv6:             forwardingready.StatusNotReady,
		Stopped:          cleanStop,
		IPv4StaysInPlace: ipv4Stays,
		IPv6StaysInPlace: ipv6Stays,
	})
	d.setReadinessServer(nil)
	runner.cancel()
	<-runner.done
}

func (d *Daemon) forwardingStaysInPlaceOnCleanStop() (bool, bool) {
	last := d.ForwardingReadinessReport()
	if last.IPv4 != forwardingready.StatusReady && last.IPv6 != forwardingready.StatusReady {
		return false, false
	}

	if d.openFlowApply() != nil {
		return last.IPv4 == forwardingready.StatusReady, last.IPv6 == forwardingready.StatusReady
	}

	ipv4Stays := last.IPv4 == forwardingready.StatusReady
	if last.IPv6 != forwardingready.StatusReady {
		return ipv4Stays, false
	}

	if d.role != roleWAN || d.cfg.LiveState == nil {
		return ipv4Stays, true
	}

	return ipv4Stays, d.kernelIPv6StaysInPlace(d.cfg.LiveState.Snapshot())
}

func (d *Daemon) kernelIPv6StaysInPlace(snapshot wanstate.Snapshot) bool {
	var reporter bgpShutdownRetentionReporter

	for _, mod := range d.modules {
		if candidate, ok := mod.(bgpShutdownRetentionReporter); ok {
			reporter = candidate

			break
		}
	}

	for name, routing := range snapshot.Routing {
		if !routing.SelectionEnabled {
			continue
		}

		health, known := snapshot.Health[name]
		member := memberForwardingReadiness(routing, health, known)
		if !member.IPv6 {
			continue
		}

		if reporter == nil {
			return true
		}

		configured, retained := reporter.ProviderRoutesRetainedOnShutdown(name)
		if !configured || retained {
			return true
		}
	}

	return false
}
