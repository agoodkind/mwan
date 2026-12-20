// Package forwardingready reports current gateway forwarding readiness over a Unix socket.
package forwardingready

// Gateway services exchange per-family forwarding readiness over a Unix domain
// socket. The interface manager publishes ready, not ready, or not determined
// status for IPv4 and IPv6, and the agent reads that stream to control BGP
// announcements.
//
// Example:
//
//	{"ipv4":"ready","ipv6":"not_determined"}
//	{"ipv4":"not_ready","ipv6":"not_ready","stopped":true,"ipv4_stays_in_place":true,"ipv6_stays_in_place":true}

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"syscall"
	"time"

	internalclock "goodkind.io/mwan/gateway/internal/clock"
)

const unixNetwork = "unix"

var (
	errUnknownStatus      = errors.New("unknown forwarding readiness status")
	errNonPositiveTimeout = errors.New("forwarding readiness timeout must be positive")
)

// Status represents the forwarding readiness state of one address family.
type Status string

const (
	// StatusNotDetermined marks an address family whose initial check has not
	// finished yet.
	StatusNotDetermined Status = "not_determined"
	// StatusReady marks an address family that can forward traffic.
	StatusReady Status = "ready"
	// StatusNotReady marks an address family that cannot forward traffic.
	StatusNotReady Status = "not_ready"
)

// UnmarshalJSON decodes both named status strings and legacy boolean values.
func (s *Status) UnmarshalJSON(data []byte) error {
	var ready bool
	if err := json.Unmarshal(data, &ready); err == nil {
		if ready {
			*s = StatusReady
		} else {
			*s = StatusNotReady
		}

		return nil
	}

	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return fmt.Errorf("decode forwarding readiness status: %w", err)
	}

	switch Status(text) {
	case StatusNotDetermined, StatusReady, StatusNotReady:
		*s = Status(text)

		return nil
	default:
		return fmt.Errorf("%w %q", errUnknownStatus, text)
	}
}

// Report describes per-family forwarding readiness and clean-stop retention.
type Report struct {
	IPv4             Status `json:"ipv4"`
	IPv6             Status `json:"ipv6"`
	Stopped          bool   `json:"stopped,omitempty"`
	IPv4StaysInPlace bool   `json:"ipv4_stays_in_place,omitempty"`
	IPv6StaysInPlace bool   `json:"ipv6_stays_in_place,omitempty"`
}

// State converts the report into per-family ready booleans.
func (r Report) State() State {
	return State{
		IPv4: r.IPv4 == StatusReady,
		IPv6: r.IPv6 == StatusReady,
	}
}

// State reports whether each address family can forward downstream traffic.
type State struct {
	IPv4 bool `json:"ipv4"`
	IPv6 bool `json:"ipv6"`
}

// Serve writes the current state to each Unix socket connection until ctx ends.
func Serve(
	ctx context.Context,
	socketPath string,
	timeout time.Duration,
	snapshot func() State,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("serve forwarding readiness: %w", err)
	}

	if timeout <= 0 {
		err := fmt.Errorf("forwarding readiness timeout must be positive")
		slog.ErrorContext(ctx, "forwarding readiness cannot start", "error", err)

		return err
	}

	if snapshot == nil {
		err := fmt.Errorf("forwarding readiness snapshot is nil")
		slog.ErrorContext(ctx, "forwarding readiness cannot start", "error", err)

		return err
	}

	listener, err := net.ListenUnix(
		unixNetwork,
		&net.UnixAddr{Name: socketPath, Net: unixNetwork},
	)
	if err != nil && errors.Is(err, syscall.EADDRINUSE) {
		if removeErr := removeStaleSocket(ctx, socketPath, timeout); removeErr != nil {
			slog.ErrorContext(
				ctx,
				"forwarding readiness socket unavailable",
				"path",
				socketPath,
				"error",
				removeErr,
			)

			return fmt.Errorf("prepare forwarding readiness socket: %w", removeErr)
		}

		listener, err = net.ListenUnix(
			unixNetwork,
			&net.UnixAddr{Name: socketPath, Net: unixNetwork},
		)
	}

	if err != nil {
		slog.ErrorContext(
			ctx,
			"forwarding readiness listen failed",
			"path",
			socketPath,
			"error",
			err,
		)

		return fmt.Errorf("listen on forwarding readiness socket: %w", err)
	}

	defer func() { _ = listener.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			slog.ErrorContext(ctx, "forwarding readiness accept failed", "error", err)

			return fmt.Errorf("accept forwarding readiness connection: %w", err)
		}

		writeState(ctx, conn, timeout, snapshot)
	}
}

func removeStaleSocket(ctx context.Context, socketPath string, timeout time.Duration) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"inspect forwarding readiness socket failed",
			"path",
			socketPath,
			"error",
			err,
		)

		return fmt.Errorf("inspect forwarding readiness socket: %w", err)
	}

	if info.Mode()&os.ModeSocket == 0 {
		err := fmt.Errorf("forwarding readiness path is not a socket")
		slog.ErrorContext(
			ctx,
			"forwarding readiness socket path is occupied",
			"path",
			socketPath,
			"error",
			err,
		)

		return err
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, unixNetwork, socketPath)
	if err == nil {
		_ = conn.Close()
		err := fmt.Errorf("forwarding readiness socket is active")
		slog.ErrorContext(
			ctx,
			"forwarding readiness socket already active",
			"path",
			socketPath,
			"error",
			err,
		)

		return err
	}

	if !errors.Is(err, syscall.ECONNREFUSED) {
		slog.ErrorContext(
			ctx,
			"check forwarding readiness socket failed",
			"path",
			socketPath,
			"error",
			err,
		)

		return fmt.Errorf("check forwarding readiness socket: %w", err)
	}

	if err := os.Remove(socketPath); err != nil {
		slog.ErrorContext(
			ctx,
			"remove stale forwarding readiness socket failed",
			"path",
			socketPath,
			"error",
			err,
		)

		return fmt.Errorf("remove stale forwarding readiness socket: %w", err)
	}

	return nil
}

func writeState(ctx context.Context, conn net.Conn, timeout time.Duration, snapshot func() State) {
	defer func() { _ = conn.Close() }()
	clock := internalclock.Real{}
	if err := conn.SetWriteDeadline(clock.Now().Add(timeout)); err != nil {
		slog.WarnContext(ctx, "set forwarding readiness write deadline failed", "error", err)
		return
	}

	if err := json.NewEncoder(conn).Encode(snapshot()); err != nil {
		slog.WarnContext(ctx, "write forwarding readiness state failed", "error", err)
	}
}

// Read returns one current state from the Unix socket.
func Read(ctx context.Context, socketPath string, timeout time.Duration) (State, error) {
	report, err := ReadReport(ctx, socketPath, timeout)
	if err != nil {
		return State{IPv4: false, IPv6: false}, err
	}

	return report.State(), nil
}
