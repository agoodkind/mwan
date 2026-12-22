package notify

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Manager is the concrete Notifier. It owns the per-(kind, key) state
// map plus the repeat cadence resolver, and routes the rendered email
// through an optional Sink. The journald path is the same slog logger
// the rest of mwan uses, so alerts still surface in logs even when the
// email Sink is nil.
//
// Concurrency: safe for concurrent Notify and Resolve calls.
type Manager struct {
	cfg  Config
	log  *slog.Logger
	sink Sink

	mu    sync.Mutex
	state map[string]alertState
}

// Sink is the email-delivery boundary. The Manager calls Send for each
// emit decision (transition or repeat). A nil Sink degrades the
// Manager to journald-only behaviour.
type Sink interface {
	Send(ctx context.Context, level slog.Level, msg string, fields []slog.Attr) error
}

// alertState is the per-(kind, key) memory: was the alert active last
// time we saw it, when did we last emit, and at what level.
//
// lastLevel is recorded at Notify-emit time so Resolve can re-emit the
// recovery line at the same severity. Without this, Resolve would log
// at INFO and be filtered out by EmailConfig.MinLevel (default ERROR),
// leaving open alerts in the inbox with no visible close.
type alertState struct {
	active    bool
	lastEmit  time.Time
	lastLevel slog.Level
}

// errLogRequired signals a structural precondition: the Manager needs
// a non-nil [slog.Logger] because every emit goes through journald
// even when the Sink is nil. Returned from newManager.
var errLogRequired = errors.New("notify: log is required")

// newManager constructs a Manager with the given config, logger, and
// sink. log must be non-nil; the constructor wires
// log.With("component", "notify") on the supplied [slog.Logger] so
// emits show up grouped in journald. Returns an error rather than
// panicking so callers can surface the precondition through their
// startup error path.
func newManager(log *slog.Logger, cfg Config, sink Sink) (*Manager, error) {
	if log == nil {
		return nil, errLogRequired
	}

	return &Manager{
		cfg:   cfg,
		log:   log.With("component", "notify"),
		sink:  sink,
		mu:    sync.Mutex{},
		state: map[string]alertState{},
	}, nil
}

const fixedAlertAttrCount = 3

// Notify opens or repeats an alert for
// (event.Kind, event.Key).
//
// Callstack: controller / modules > [notify]
//
// Called by:
//
//	controller, health, ovs, ebgp via env.Alerts
//
// Calls:
//   - notifyAt (manager.go)
//
// What it does:
//  1. Returns right away when Manager or logger
//     is nil.
//  2. Defaults event.Now to the wall clock and
//     delegates to notifyAt.
//
// Example:
//
//	An ERROR probe timeout for enatt0 marks the
//	alert active, logs it, and emails the sink.
func (m *Manager) Notify(ctx context.Context, event Event) {
	if m == nil || m.log == nil {
		return
	}

	now := event.Now
	if now.IsZero() {
		now = time.Now()
	}

	m.notifyAt(ctx, now, event.Level, event.Kind, event.Key, event.Message, event.Fields...)
}

// Resolve clears an active alert for (kind, key)
// and emits a recovery record.
//
// Callstack: controller / modules > [notify]
//
// Called by:
//
//	controller, health, ovs, ebgp via env.Alerts
//
// Calls:
//   - resolveAt (manager.go)
//
// What it does:
//  1. Returns right away when Manager or logger
//     is nil.
//  2. Clears active state and re-emits recovery
//     at the original alert severity.
//
// Example:
//
//	Recovery on enatt0 clears the active alert
//	and emits "RECOVERED: uplink recovered".
func (m *Manager) Resolve(ctx context.Context, kind, key, msg string, fields ...slog.Attr) {
	if m == nil || m.log == nil {
		return
	}

	m.resolveAt(ctx, time.Now(), kind, key, msg, fields...)
}

// Active reports whether an alert for (kind, key)
// is currently open.
//
// Callstack: controller / modules > [notify]
//
// Called by:
//
//	health and failover alert checks
//
// Calls:
//   - none (reads state map under mutex)
//
// What it does:
//  1. Returns false if Manager or logger is nil.
//  2. Checks the active flag for kind|key under
//     Manager.mu.
//
// Example:
//
//	Checking kind="wan" key="enatt0" after a
//	probe failure returns true until Resolve.
func (m *Manager) Active(kind, key string) bool {
	if m == nil || m.log == nil {
		return false
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.state[kind+"|"+key]

	return ok && state.active
}

// notifyAt evaluates alert transition and repeat
// timers under Manager.mu and emits when due.
//
// Callstack: controller / modules > [notify]
//
// Called by:
//
//	Manager.Notify (manager.go)
//
// Calls:
//   - emit (manager.go)
//
// What it does:
//  1. Emits on first transition to active or
//     once the per-kind repeat interval passes.
//  2. Records lastEmit and lastLevel for future
//     repeat and Resolve calls.
func (m *Manager) notifyAt(
	ctx context.Context,
	now time.Time,
	level slog.Level,
	kind string,
	key string,
	msg string,
	fields ...slog.Attr,
) {
	m.mu.Lock()
	defer m.mu.Unlock()
	alertID := kind + "|" + key
	state, exists := m.state[alertID]
	shouldEmit := !exists || !state.active
	repeatEvery := m.cfg.RepeatEvery
	if d, ok := m.cfg.PerKind[kind]; ok {
		repeatEvery = d
	}

	if !shouldEmit && repeatEvery > 0 && now.Sub(state.lastEmit) >= repeatEvery {
		shouldEmit = true
	}

	transition := !exists || !state.active
	state.active = true
	if shouldEmit {
		state.lastEmit = now
		state.lastLevel = level
		m.emit(ctx, level, kind, key, msg, transition, false, fields)
	}

	m.state[alertID] = state
}

// resolveAt marks an active alert inactive under
// Manager.mu and emits a RECOVERED record.
//
// Callstack: controller / modules > [notify]
//
// Called by:
//
//	Manager.Resolve (manager.go)
//
// Calls:
//   - emit (manager.go)
//
// What it does:
//  1. Returns right away when the alert is not
//     currently active.
//  2. Prefixes msg with "RECOVERED: " if absent
//     and emits at the original alert level.
func (m *Manager) resolveAt(
	ctx context.Context,
	now time.Time,
	kind string,
	key string,
	msg string,
	fields ...slog.Attr,
) {
	m.mu.Lock()
	defer m.mu.Unlock()
	alertID := kind + "|" + key
	state, exists := m.state[alertID]
	if !exists || !state.active {
		return
	}

	state.active = false
	state.lastEmit = now
	m.state[alertID] = state
	level := state.lastLevel
	// Defensive: an alertState may exist with active=true but lastLevel
	// unset if a future code path ever marks active without going
	// through the emit branch. Fall back to WARN so the recovery still
	// surfaces.
	if level == 0 {
		level = slog.LevelWarn
	}

	if !strings.HasPrefix(msg, "RECOVERED:") {
		msg = "RECOVERED: " + msg
	}

	m.emit(ctx, level, kind, key, msg, false, true, fields)
}

// emit writes an alert record to slog and sends
// it to the optional email Sink.
//
// Callstack: notify > [emit] > slog / email
//
// Called by:
//
//	notifyAt, resolveAt (manager.go)
//
// Calls:
//   - m.log.LogAttrs (in slog)
//   - m.sink.Send (in email sink)
//
// What it does:
//  1. Appends alert_kind, alert_key, and state
//     attributes, then logs through slog.
//  2. When sink is set, sends the email alert
//     and logs a warning on delivery failure.
func (m *Manager) emit(
	ctx context.Context,
	level slog.Level,
	kind string,
	key string,
	msg string,
	transition bool,
	resolved bool,
	fields []slog.Attr,
) {
	attrs := make([]slog.Attr, 0, len(fields)+fixedAlertAttrCount)
	attrs = append(attrs, slog.String("alert_kind", kind))
	attrs = append(attrs, slog.String("alert_key", key))
	if resolved {
		attrs = append(attrs, slog.Bool("resolved", true))
	} else {
		attrs = append(attrs, slog.Bool("transition", transition))
	}

	attrs = append(attrs, fields...)
	m.log.LogAttrs(ctx, level, msg, attrs...)
	if m.sink == nil {
		return
	}

	if err := m.sink.Send(ctx, level, msg, attrs); err != nil {
		m.log.WarnContext(
			ctx,
			"notify sink send failed",
			"err",
			err,
			"alert_kind",
			kind,
			"alert_key",
			key,
		)
	}
}
