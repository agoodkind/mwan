package bgp

import (
	"context"
	"errors"
	"fmt"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

var (
	errSessionNoGracefulRestart = errors.New("bgp session has no graceful restart time")
	errSessionAlreadyActive     = errors.New(
		"bgp session already started or already retains routes",
	)
)

// KeepRoutes snapshots existing kernel routes before Start when a restarted
// daemon resumes an external BGP session that exited via StopRetaining.
//
// It records currently installed prefixes on the session interface and arms
// a retention deadline timer. The subsequent Start launches GoBGP without
// adding the peer until Connect runs; routes not re-announced before the
// IPv6 End-of-RIB marker or deadline are withdrawn. Returns a wrapped static
// error when graceful restart is disabled or the session is already active.
//
// Example:
//
//	Input:  restarted daemon resumes eBGP session with 120s restart deadline
//	Output: existing kernel routes retained until End-of-RIB or deadline.
func (s *Session) KeepRoutes(ctx context.Context, deadline time.Time) error {
	if s.cfg.GracefulRestartSeconds == 0 {
		s.log.WarnContext(
			ctx,
			"keep routes requires graceful restart",
			"err",
			errSessionNoGracefulRestart,
		)

		return fmt.Errorf("%w: %q", errSessionNoGracefulRestart, s.cfg.Name)
	}

	installed, err := s.fib.Installed(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "failed to read the retained BGP session routes", "error", err)

		return fmt.Errorf("read bgp session %q retained routes: %w", s.cfg.Name, err)
	}

	timerContext := context.WithoutCancel(ctx)
	s.mu.Lock()
	if s.started || s.retaining {
		s.mu.Unlock()
		s.log.WarnContext(
			ctx,
			"keep routes rejected on active session",
			"err",
			errSessionAlreadyActive,
		)

		return fmt.Errorf("%w: %q", errSessionAlreadyActive, s.cfg.Name)
	}

	s.retaining = true

	for _, prefix := range installed {
		s.retained[prefix] = struct{}{}
	}

	// The callback receives the generation by value and compares it with the
	// generation field only after it locks the mutex.
	s.retainGeneration++
	generation := s.retainGeneration
	s.retainTimer = s.afterFunc(
		deadline.Sub(s.clock.Now()),
		func() {
			s.endRetention(timerContext, generation)
		},
	)
	s.enqueueChangeLocked()
	s.mu.Unlock()

	s.deliverChanges()
	s.log.InfoContext(
		ctx,
		"kernel retains routes installed by the previous process during the BGP session restart",
		"peer",
		s.peerKey,
		"retained",
		installed,
		"deadline",
		deadline,
	)

	return nil
}

// GracefulRestartNegotiated reports whether the established BGP peer
// advertised RFC 4724 graceful restart for IPv6 unicast so shutdown logic
// can choose between StopRetaining and Stop.
//
// Returns true only while the session is currently established and the peer
// OPEN message included an IPv6 unicast graceful restart capability tuple.
//
// Example:
//
//	Input:  established peer 2001:db8::1 negotiated IPv6 unicast GR in OPEN
//	Output: true so planned daemon restart uses StopRetaining instead of Stop.
func (s *Session) GracefulRestartNegotiated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.established && s.gracefulRestart
}

func ipv6GracefulRestart(capabilities []bgppkt.ParameterCapabilityInterface) bool {
	for _, capability := range capabilities {
		gracefulRestart, ok := capability.(*bgppkt.CapGracefulRestart)
		if !ok {
			continue
		}

		for _, tuple := range gracefulRestart.Tuples {
			if tuple.AFI == bgppkt.AFI_IP6 && tuple.SAFI == bgppkt.SAFI_UNICAST {
				return true
			}
		}
	}

	return false
}

// Connect adds the configured BGP peer to a session that Start launched in
// route-retention mode after KeepRoutes.
//
// Calling Connect on an already connected session returns nil. Returns
// errSessionNotStarted when called before Start, or any GoBGP AddPeer error.
//
// Example:
//
//	Input:  retained session started after KeepRoutes is ready to peer
//	Output: peer 2001:db8::1 added to GoBGP to begin route re-learning.
func (s *Session) Connect(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		s.log.WarnContext(ctx, "connect rejected on stopped session", "err", errSessionNotStarted)

		return fmt.Errorf("%w: %q", errSessionNotStarted, s.cfg.Name)
	}

	if s.connected {
		return nil
	}

	if err := s.addPeer(ctx, s.server); err != nil {
		return err
	}

	s.connected = true
	s.log.InfoContext(
		ctx,
		"bgp session connecting after a start with retained routes",
		"peer",
		s.peerKey,
		"advertised",
		len(s.advertised),
		"retaining",
		s.retaining,
	)

	return nil
}

// StopRetaining shuts down the GoBGP server with AllowGracefulRestart
// during a planned daemon restart while leaving kernel routes installed.
//
// It requires GracefulRestartSeconds > 0, cancels watches and retention
// timers, and calls StopBgp without sending a NOTIFICATION. Use Stop when
// transport settings change or routes must be withdrawn immediately.
//
// Example:
//
//	Input:  planned systemd restart of mwan-daemon with GR enabled
//	Output: GoBGP stops without NOTIFICATION and kernel routes stay active.
func (s *Session) StopRetaining(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	if s.cfg.GracefulRestartSeconds == 0 {
		s.log.WarnContext(
			ctx,
			"stop retaining requires graceful restart",
			"err",
			errSessionNoGracefulRestart,
		)

		return fmt.Errorf("%w: %q", errSessionNoGracefulRestart, s.cfg.Name)
	}

	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return nil
	}

	s.cancelWatch()
	s.stopRetainTimerLocked()
	// The process exits after this call. BgpServer.Stop repeats StopBgp
	// without AllowGracefulRestart.
	stopErr := s.server.StopBgp(ctx, &apipb.StopBgpRequest{AllowGracefulRestart: true})
	wasEstablished := s.established
	s.resetStoppedLocked()
	if wasEstablished {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()
	if stopErr != nil {
		s.log.ErrorContext(ctx, "stop bgp session with retained routes failed", "error", stopErr)

		return fmt.Errorf("stop bgp session %q with retained routes: %w", s.cfg.Name, stopErr)
	}

	s.log.InfoContext(ctx, "bgp session stopped with retained routes")

	return nil
}

// CancelRetention disarms a KeepRoutes deadline timer on an unstarted
// session when startup aborts before Start runs.
//
// It clears the in-memory retained prefix set and notifies OnChange
// listeners without deleting any kernel routes. Calling CancelRetention on
// a started or non-retaining session is a no-op.
//
// Example:
//
//	Input:  daemon reload aborts before restarting an external BGP session
//	Output: retention timer disarmed and in-memory retained set cleared.
func (s *Session) CancelRetention() {
	s.mu.Lock()
	if s.started || !s.retaining {
		s.mu.Unlock()

		return
	}

	s.retaining = false
	s.stopRetainTimerLocked()
	clear(s.retained)
	s.retainGeneration++
	s.enqueueChangeLocked()
	s.mu.Unlock()

	s.deliverChanges()
}
