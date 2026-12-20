package agent

// The agent maintains a persistent Unix socket stream to the interface manager
// forwarding readiness server. Clean-stop reports with per-family retention
// keep BGP announcements active while the interface manager restarts, while
// sudden stream loss or a not-ready report withdraws affected families.
//
// Example:
//
//	clean stop with ipv6_stays_in_place=true -> agent keeps IPv6 route across reconnect
//	stream EOF without clean stop -> agent withdraws announced routes immediately

import (
	"context"
	"fmt"
	"time"

	"goodkind.io/mwan/gateway/internal/bgp"
	internalclock "goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/forwardingready"
)

type bgpController interface {
	Status(ctx context.Context) bgp.Status
	IsEstablished(ctx context.Context) bool
	AnnounceDefault() error
	WithdrawDefault() error
	SetDefaultAnnouncements(ipv4, ipv6 bool) error
	ReconcileReadiness(ctx context.Context, ipv4, ipv6 forwardingready.Status) error
}

// SetForwardingReady configures ifmgr readiness streaming for BGP announcements.
// When requireAllFamilies is true, AnnounceRoutes requires every configured family to be ready.
func (a *Server) SetForwardingReady(
	path string,
	pollInterval time.Duration,
	readTimeout time.Duration,
	ipv4 bool,
	ipv6 bool,
	requireAllFamilies bool,
) {
	a.forwardingMu.Lock()
	defer a.forwardingMu.Unlock()
	a.forwardingPath = path
	a.forwardingPollInterval = pollInterval
	a.forwardingReadTimeout = readTimeout
	a.announceIPv4 = ipv4
	a.announceIPv6 = ipv6
	a.requireAllFamilies = requireAllFamilies
}

func (a *Server) newTimer(delay time.Duration) *internalclock.Timer {
	if timerClock, ok := a.clock.(internalclock.TimerClock); ok {
		return timerClock.NewTimer(delay)
	}

	return internalclock.NewWallTimer(delay)
}

func (a *Server) readForwardingReport(ctx context.Context) (forwardingready.Report, error) {
	readCtx, cancel := context.WithTimeout(ctx, a.forwardingReadTimeout)
	defer cancel()

	report, err := forwardingready.ReadReport(readCtx, a.forwardingPath, a.forwardingReadTimeout)
	if err != nil {
		if err.Error() != a.lastReadError {
			a.log.WarnContext(ctx, "read forwarding readiness failed", "error", err)
			a.lastReadError = err.Error()
		}

		return forwardingready.Report{
			IPv4:             forwardingready.StatusNotDetermined,
			IPv6:             forwardingready.StatusNotDetermined,
			Stopped:          false,
			IPv4StaysInPlace: false,
			IPv6StaysInPlace: false,
		}, fmt.Errorf("read forwarding readiness: %w", err)
	}

	a.lastReadError = ""

	return report, nil
}

func (a *Server) dialForwardingStream(
	ctx context.Context,
) (*forwardingready.Stream, forwardingready.Report, error) {
	a.forwardingMu.Lock()
	path := a.forwardingPath
	timeout := a.forwardingReadTimeout
	a.forwardingMu.Unlock()

	stream, report, err := forwardingready.DialStream(ctx, path, timeout)
	if err != nil {
		if a.recordReadError(err) {
			a.log.WarnContext(ctx, "read forwarding readiness failed", "error", err)
		}

		return nil, forwardingready.Report{
			IPv4:             forwardingready.StatusNotDetermined,
			IPv6:             forwardingready.StatusNotDetermined,
			Stopped:          false,
			IPv4StaysInPlace: false,
			IPv6StaysInPlace: false,
		}, fmt.Errorf("dial forwarding readiness stream: %w", err)
	}

	a.clearReadError()

	return stream, report, nil
}

func (a *Server) recordReadError(err error) bool {
	a.forwardingMu.Lock()
	defer a.forwardingMu.Unlock()

	if err.Error() == a.lastReadError {
		return false
	}

	a.lastReadError = err.Error()

	return true
}

func (a *Server) logReadError(ctx context.Context, err error) {
	if a.recordReadError(err) {
		a.log.WarnContext(ctx, "read forwarding readiness failed", "error", err)
	}
}

func (a *Server) clearReadError() {
	a.forwardingMu.Lock()
	a.lastReadError = ""
	a.forwardingMu.Unlock()
}

func (a *Server) pollForwardingReady(ctx context.Context) {
	for {
		stream, initial, err := a.dialForwardingStream(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			a.handleForwardingReadFailure(ctx, false)
			if !a.waitForwardingRetry(ctx) {
				return
			}

			continue
		}

		a.consumeForwardingStream(ctx, stream, initial)
		if ctx.Err() != nil {
			return
		}

		if !a.waitForwardingRetry(ctx) {
			return
		}
	}
}

func (a *Server) consumeForwardingStream(
	ctx context.Context,
	stream *forwardingready.Stream,
	initial forwardingready.Report,
) {
	defer func() { _ = stream.Close() }()

	if a.handleForwardingReport(ctx, initial) {
		return
	}

	for {
		report, err := stream.Next(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			a.logReadError(ctx, err)
			a.handleForwardingReadFailure(ctx, true)

			return
		}

		a.clearReadError()
		if a.handleForwardingReport(ctx, report) {
			return
		}
	}
}

func (a *Server) waitForwardingRetry(ctx context.Context) bool {
	a.forwardingMu.Lock()
	interval := a.forwardingPollInterval
	a.forwardingMu.Unlock()

	timer := a.newTimer(interval)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C():
		return true
	}
}

func (a *Server) reconcileForwardingReady(ctx context.Context) {
	a.forwardingMu.Lock()
	if a.manualWithdraw || a.bgp == nil || a.forwardingPath == "" {
		a.forwardingMu.Unlock()
		return
	}

	report, err := a.readForwardingReport(ctx)
	a.forwardingMu.Unlock()

	if err != nil {
		a.handleForwardingReadFailure(ctx, false)
		return
	}

	a.handleForwardingReport(ctx, report)
}

func (a *Server) handleForwardingReport(ctx context.Context, report forwardingready.Report) bool {
	a.forwardingMu.Lock()
	defer a.forwardingMu.Unlock()

	if a.manualWithdraw || a.bgp == nil || a.forwardingPath == "" {
		return report.Stopped
	}

	if report.Stopped {
		a.retainedIPv4 = report.IPv4StaysInPlace
		a.retainedIPv6 = report.IPv6StaysInPlace
		v4Status := a.failureStatusLocked(ctx, true, a.retainedIPv4)
		v6Status := a.failureStatusLocked(ctx, false, a.retainedIPv6)
		if v4Status != forwardingready.StatusNotDetermined ||
			v6Status != forwardingready.StatusNotDetermined {
			if err := a.bgp.ReconcileReadiness(ctx, v4Status, v6Status); err != nil {
				a.log.ErrorContext(ctx, "reconcile BGP announcements failed", "error", err)
			}
		}

		return true
	}

	a.recordDeterminedLocked(report)
	if err := a.bgp.ReconcileReadiness(ctx, report.IPv4, report.IPv6); err != nil {
		a.log.ErrorContext(ctx, "reconcile BGP announcements failed", "error", err)
	}

	return false
}

func (a *Server) handleForwardingReadFailure(ctx context.Context, fromRunningStream bool) {
	a.forwardingMu.Lock()
	defer a.forwardingMu.Unlock()

	if a.manualWithdraw || a.bgp == nil || a.forwardingPath == "" {
		return
	}

	if fromRunningStream {
		a.retainedIPv4 = false
		a.retainedIPv6 = false
	}

	v4Status := a.failureStatusLocked(ctx, true, a.retainedIPv4)
	v6Status := a.failureStatusLocked(ctx, false, a.retainedIPv6)
	if v4Status == forwardingready.StatusNotDetermined &&
		v6Status == forwardingready.StatusNotDetermined {
		return
	}

	if err := a.bgp.ReconcileReadiness(ctx, v4Status, v6Status); err != nil {
		a.log.ErrorContext(ctx, "reconcile BGP announcements failed", "error", err)
	}
}

func (a *Server) recordDeterminedLocked(report forwardingready.Report) {
	if report.IPv4 == forwardingready.StatusReady || report.IPv4 == forwardingready.StatusNotReady {
		a.determinedIPv4 = true
		a.retainedIPv4 = false
	}

	if report.IPv6 == forwardingready.StatusReady || report.IPv6 == forwardingready.StatusNotReady {
		a.determinedIPv6 = true
		a.retainedIPv6 = false
	}
}

func (a *Server) failureStatusLocked(
	ctx context.Context,
	ipv4 bool,
	retained bool,
) forwardingready.Status {
	if retained {
		return forwardingready.StatusNotDetermined
	}

	if ipv4 {
		if a.determinedIPv4 || a.bgp.Status(ctx).AnnouncingV4 {
			return forwardingready.StatusNotReady
		}

		return forwardingready.StatusNotDetermined
	}

	if a.determinedIPv6 || a.bgp.Status(ctx).AnnouncingV6 {
		return forwardingready.StatusNotReady
	}

	return forwardingready.StatusNotDetermined
}
