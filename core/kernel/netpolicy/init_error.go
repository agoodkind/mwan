package netpolicy

import (
	"context"
	"errors"
)

// ProbeSetupError wraps local probe initialization
// failures so callers keep original diagnostics.
type ProbeSetupError struct {
	cause error
}

// Error returns the underlying setup failure text.
//
// Callstack: probe > [ProbeSetupError.Error]
//
// Called by:
//   - callers formatting probe errors
//
// What it does:
//  1. Returns the wrapped cause message directly.
//
// Example:
//
//	A bind failure for missing link enwan0 returns
//	its original ENODEV message.
func (failure *ProbeSetupError) Error() string {
	return failure.cause.Error()
}

// Unwrap exposes the underlying cause for
// [errors.Is] and [errors.As] checks.
//
// Callstack: probe > [ProbeSetupError.Unwrap]
//
// Called by:
//   - [errors.Is] / [errors.As] callers
//
// What it does:
//  1. Returns the wrapped cause error.
//
// Example:
//
//	Unwrapping a permission failure exposes EPERM.
func (failure *ProbeSetupError) Unwrap() error {
	return failure.cause
}

// NewProbeSetupError wraps cause as a
// ProbeSetupError unless cause is a context error.
//
// Callstack: probe > [NewProbeSetupError]
//
// Called by:
//   - probe backend setup paths
//
// What it does:
//  1. Returns [context.Canceled] or
//     [context.DeadlineExceeded] directly.
//  2. Wraps all other errors in ProbeSetupError.
//
// Example:
//
//	A canceled context stays [context.Canceled]; a
//	socket bind error becomes *ProbeSetupError.
func NewProbeSetupError(cause error) error {
	if cause == nil {
		return nil
	}

	if errors.Is(cause, context.Canceled) ||
		errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}

	return &ProbeSetupError{cause: cause}
}

// IsProbeSetupError reports whether err wraps a
// ProbeSetupError.
//
// Callstack: probe > [IsProbeSetupError]
//
// Called by:
//   - health and observation error classifiers
//
// What it does:
//  1. Checks err with [errors.As] for
//     *ProbeSetupError.
//
// Example:
//
//	Returns true for a wrapped bind error and false
//	for a remote timeout.
func IsProbeSetupError(err error) bool {
	var setupErr *ProbeSetupError

	return errors.As(err, &setupErr)
}
