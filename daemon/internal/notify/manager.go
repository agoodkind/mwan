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
	cfg   Config
	log   *slog.Logger
	sink  Sink
	clock clock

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
		clock: realClock{},
		mu:    sync.Mutex{},
		state: map[string]alertState{},
	}, nil
}

const fixedAlertAttrCount = 3

// Notify records or repeats an alert for (event.Kind, event.Key) when a
// controller, health probe, or BGP session observes a fault or recovery.
//
// When event.IsRecovery is true, Notify delegates to recovery handling.
// Otherwise it emits on first transition into the active state or once the
// per-kind repeat interval elapses, using event.Now or the injected clock.
//
// Example:
//
//	Input:  ERROR event kind="wan" key="enatt0" message="probe timeout"
//	Output: alert marked active, logged via slog, and dispatched to email.
func (m *Manager) Notify(ctx context.Context, event Event) {
	if m == nil || m.log == nil {
		return
	}

	if event.IsRecovery {
		now := event.Now
		if now.IsZero() {
			now = m.clock.Now()
		}

		m.resolveAt(ctx, now, event.Kind, event.Key, event.Message, event.Fields...)

		return
	}

	now := event.Now
	if now.IsZero() {
		now = m.clock.Now()
	}

	m.notifyAt(ctx, now, event.Level, event.Kind, event.Key, event.Message, event.Fields...)
}

// Resolve clears an active alert for (kind, key) when a health check,
// controller loop, or BGP monitor observes recovery.
//
// If the alert is not currently active, Resolve returns without logging or
// sending email. Otherwise it marks the entry inactive, prefixes msg with
// "RECOVERED: " when absent, and emits the recovery at the original alert
// severity so emailSink passes the same EmailConfig.MinLevel threshold.
//
// Example:
//
//	Input:  kind="wan" key="enatt0" message="uplink recovered"
//	Output: active alert cleared and "RECOVERED: uplink recovered" emitted.
func (m *Manager) Resolve(ctx context.Context, kind, key, msg string, fields ...slog.Attr) {
	if m == nil || m.log == nil {
		return
	}

	m.resolveAt(ctx, m.clock.Now(), kind, key, msg, fields...)
}

// Active reports whether an alert for (kind, key) is currently open in the
// manager state table during health or failover checks.
//
// Returns false when Manager is nil, disabled, or the alert has been
// resolved. Access is serialized by Manager.mu.
//
// Example:
//
//	Input:  query kind="wan" key="enatt0" after an unresolved probe failure
//	Output: true until Resolve clears the entry.
func (m *Manager) Active(kind, key string) bool {
	if m == nil || m.log == nil {
		return false
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.state[kind+"|"+key]

	return ok && state.active
}

// notifyAt is the deterministic-clock entry point used by the
// state-change tests. The public Notify consults the injected clock
// when event.Now is zero, then funnels here.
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

// resolveAt is the deterministic-clock entry point for Resolve. The
// public Resolve consults the injected clock then funnels here.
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

// emit logs the record through the slog journal path and (when the
// sink is non-nil) hands it to the email sink. The sink errors are
// logged at WARN since failing to deliver an alert is itself an
// alert-worthy condition, but the slog emit always succeeds.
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
