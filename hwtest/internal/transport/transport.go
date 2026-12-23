// Package transport defines the controller-to-agent boundary and Unix-socket
// tunnel contracts used to control remote test hosts without opening network
// ports on the agent.
//
// Example:
//
//	The controller holds one AgentClient for the peer host and one for
//	the card host. Any lost connection returns ConnectionError containing
//	the last captured stderr lines from the remote agent.
package transport

import (
	"context"
	"fmt"
	"strings"

	"goodkind.io/mwan/hwtest/internal/runner"
)

// ConnectionError reports a lost remote agent connection together with the
// trailing stderr lines recorded before the failure.
type ConnectionError struct {
	Host       string
	Cause      error
	StderrTail string
}

// Error formats the host name, underlying failure, and stderr tail.
//
// It preserves diagnostic context so operators see why the remote agent
// stopped without re-running the step.
//
// Example:
//
//	"agent connection lost on card: EOF (stderr: permission denied)"
func (e ConnectionError) Error() string {
	trimmed := strings.TrimSpace(e.StderrTail)
	if trimmed == "" {
		return fmt.Sprintf("agent connection lost on %s: %v", e.Host, e.Cause)
	}

	return fmt.Sprintf("agent connection lost on %s: %v (stderr: %s)", e.Host, e.Cause, trimmed)
}

// Unwrap returns the underlying transport error for [errors.Is] and
// [errors.As].
//
// It exposes Cause without hiding the host label or stderr tail.
//
// Example:
//
//	errors.Is(connErr, io.EOF) returns true when Cause is io.EOF.
func (e ConnectionError) Unwrap() error {
	return e.Cause
}

// AgentClient sends commands to a remote mwan-hwtest agent over a single
// tunneled Unix socket.
type AgentClient interface {
	Host() string
	Ping(ctx context.Context) error
	Run(ctx context.Context, spec runner.CommandSpec) (runner.CommandResult, error)
	Close() error
}

// Dialer opens one authenticated SSH session and returns an AgentClient
// tunneled over a remote Unix socket.
type Dialer interface {
	Dial(ctx context.Context, host string) (AgentClient, error)
}
