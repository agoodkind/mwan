package netif

import (
	"context"
	"errors"
	"net"
	"os"
)

// ProbeSetupError lets consumers reject local initialization failures with
// the original diagnostics.
type ProbeSetupError struct {
	cause error
}

// Error returns the underlying probe initialization failure text when a
// health check or operator probe cannot open or bind its local socket.
//
// Preserving the underlying error string keeps socket, permission, and
// interface-binding diagnostics intact in journald and RPC replies.
//
// Example:
//
//	Input:  SO_BINDTODEVICE fails with ENODEV on missing link enwan0
//	Output: underlying ENODEV error text returned directly.
func (failure *ProbeSetupError) Error() string {
	return failure.cause.Error()
}

// Unwrap exposes the underlying socket or validation error for [errors.Is]
// and [errors.As] inspection.
//
// Callers use Unwrap to distinguish local setup errors such as EPERM from
// remote network timeouts during WAN health evaluation.
//
// Example:
//
//	Input:  raw ICMP socket fails with EPERM due to missing CAP_NET_RAW
//	Output: unwrapped cause matches syscall.EPERM under [errors.Is].
func (failure *ProbeSetupError) Unwrap() error {
	return failure.cause
}

func probeSetupError(cause error) error {
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}

	return &ProbeSetupError{cause: cause}
}

func probeDialError(cause error) error {
	var socketError *os.SyscallError
	if errors.As(cause, &socketError) && socketError.Syscall == "socket" {
		return probeSetupError(cause)
	}

	return cause
}

func dialHTTPProbe(
	ctx context.Context,
	dialer *net.Dialer,
	network string,
	address string,
) (net.Conn, error) {
	connection, err := dialer.DialContext(ctx, network, address)

	return connection, probeDialError(err)
}
