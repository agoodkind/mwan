package controller

import (
	"context"
	"log/slog"
	"time"

	"goodkind.io/mwan/daemon/internal/notify"
)

// AlertManager is the controller-facing adapter over the notify package.
// The state machine (per-(kind, key) active/lastEmit/lastLevel plus
// repeat cadence) lives in notify.Manager. This wrapper keeps the
// existing module call surface centered on [time.Time] plus
// variadic [slog.Attr] fields.
//
// Concurrency: forwards to notify.Notifier, which is safe for concurrent
// Notify and Resolve calls.
type AlertManager struct {
	n notify.Notifier
}

// WrapNotifier adapts a notify.Notifier for Controller.Run when constructing
// Env.Alerts during daemon startup.
//
// When n is nil, WrapNotifier substitutes notify.NullNotifier so module
// EvaluateAlerts calls remain safe without nil checks. It does not start
// background goroutines or open network connections.
//
// Example:
//
//	Configured notifier: sends warning alerts and tracks repeat cadence
//	Nil notifier:        drops events safely without panicking
func WrapNotifier(n notify.Notifier) *AlertManager {
	if n == nil {
		n = notify.NullNotifier{}
	}

	return &AlertManager{n: n}
}

// NotifyContext emits an alert using the caller context.
//
// It wraps the arguments in a notify.Event with IsRecovery set to false and
// delegates emission and repeat throttling to the wrapped notify.Notifier.
//
// Example:
//
//	Input:  health module reports WAN link enatt0 unhealthy with context
//	Output: wrapped notifier emits a warning alert for key enatt0
func (a *AlertManager) NotifyContext(
	ctx context.Context,
	now time.Time,
	level slog.Level,
	kind string,
	key string,
	msg string,
	fields ...slog.Attr,
) {
	a.n.Notify(
		ctx,
		notify.Event{
			Now:        now,
			Level:      level,
			Kind:       kind,
			Key:        key,
			Message:    msg,
			Fields:     fields,
			IsRecovery: false,
		},
	)
}

// Notify emits an alert at level through the wrapped notify.Notifier.
//
// It forwards the call to NotifyContext using [context.Background] so legacy
// callers without a request context keep working.
//
// Example:
//
//	Input:  caller invokes Notify with level Warn and kind "wan-health"
//	Output: wrapped notifier emits the warning event using a background ctx
func (a *AlertManager) Notify(
	now time.Time,
	level slog.Level,
	kind string,
	key string,
	msg string,
	fields ...slog.Attr,
) {
	a.NotifyContext(context.Background(), now, level, kind, key, msg, fields...)
}

// ResolveContext clears an active alert using the caller context.
//
// Wrapped notify.Notifier reads its own clock internally, so ResolveContext
// ignores now and forwards kind, key, msg, and fields directly.
//
// Example:
//
//	Input:  health module reports WAN link enatt0 recovered with context
//	Output: wrapped notifier clears the active alert and emits recovery
func (a *AlertManager) ResolveContext(
	ctx context.Context,
	now time.Time,
	kind string,
	key string,
	msg string,
	fields ...slog.Attr,
) {
	// notify.Notifier.Resolve does not take a now; the wrapped Manager
	// reads its clock internally. The now argument is preserved on this
	// adapter only so module call sites stay unchanged.
	_ = now
	a.n.Resolve(ctx, kind, key, msg, fields...)
}

// Resolve clears an active alert keyed by kind and key.
//
// It delegates to ResolveContext with [context.Background] so the wrapped
// notify.Notifier emits recovery and treats the next Notify as fresh.
//
// Example:
//
//	Input:  caller resolves kind "bgp-down" for provider key "isp-a"
//	Output: wrapped notifier clears alert state and emits recovery
func (a *AlertManager) Resolve(now time.Time, kind, key, msg string, fields ...slog.Attr) {
	a.ResolveContext(context.Background(), now, kind, key, msg, fields...)
}

// Active reports whether the named alert is currently in the "fired but not
// resolved" state.
//
// It forwards the lookup directly to the wrapped Notifier so callers can
// check transition state without duplicating suppression logic.
//
// Example:
//
//	Input:  kind "bgp-down", key "isp-a" while session stays down
//	Output: true until Resolve clears the alert for isp-a
func (a *AlertManager) Active(kind, key string) bool {
	return a.n.Active(kind, key)
}
