package notify

import (
	"context"
	"log/slog"
)

// NullNotifier is the zero-value Notifier returned when [email] is
// unconfigured and the caller still needs an interface value. It drops
// every Notify and Resolve, and never reports anything as Active.
type NullNotifier struct{}

// Notify discards an alert event when a daemon component runs with
// NullNotifier because email and journal alerting are disabled.
//
// It ignores ctx and the Event payload, performs no I/O, and leaves no
// active alert state.
//
// Example:
//
//	Input:  fault event for kind="wan" key="enatt0" with alerting disabled
//	Output: event dropped with no log, email, or state change.
func (NullNotifier) Notify(_ context.Context, _ Event) {}

// Resolve discards a recovery event when a daemon component runs with
// NullNotifier because alerting is disabled.
//
// It ignores ctx, kind, key, msg, and fields, performs no I/O, and leaves
// no state change.
//
// Example:
//
//	Input:  recovery event for kind="wan" key="enatt0" with alerting off
//	Output: recovery ignored with no log or email emitted.
func (NullNotifier) Resolve(_ context.Context, _, _, _ string, _ ...slog.Attr) {}

// Active reports alert state for NullNotifier when a caller checks whether
// a keyed alert is currently open.
//
// Because NullNotifier stores no alert state, Active always returns false
// for every kind and key.
//
// Example:
//
//	Input:  active check for kind="wan" key="enatt0" on NullNotifier
//	Output: false always returned.
func (NullNotifier) Active(_, _ string) bool { return false }
