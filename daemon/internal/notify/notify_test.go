package notify

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type sinkRecord struct {
	level  slog.Level
	msg    string
	fields []slog.Attr
}

type captureSink struct {
	mu      sync.Mutex
	records []sinkRecord
}

func (s *captureSink) Send(
	_ context.Context,
	level slog.Level,
	msg string,
	fields []slog.Attr,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := make([]slog.Attr, len(fields))
	copy(copied, fields)
	s.records = append(s.records, sinkRecord{level: level, msg: msg, fields: copied})

	return nil
}

func (s *captureSink) snapshot() []sinkRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]sinkRecord, len(s.records))
	copy(out, s.records)

	return out
}

func TestNotifyDeliversToGenericSink(t *testing.T) {
	t.Parallel()
	handler := &captureHandler{}
	sink := &captureSink{}
	manager, err := New(Config{}, slog.New(handler), sink)
	if err != nil {
		t.Fatal(err)
	}

	manager.Notify(
		t.Context(),
		Event{
			Level:   slog.LevelError,
			Kind:    "gateway-health",
			Key:     "wan0",
			Message: "WAN probe failed",
		},
	)
	manager.Resolve(t.Context(), "gateway-health", "wan0", "WAN probe recovered")

	records := sink.snapshot()
	if len(records) != 2 {
		t.Fatalf("got %d sink records, want 2", len(records))
	}

	if records[0].level != slog.LevelError || records[0].msg != "WAN probe failed" {
		t.Fatalf("first sink record = %+v", records[0])
	}

	if records[1].level != slog.LevelError || records[1].msg != "RECOVERED: WAN probe recovered" {
		t.Fatalf("second sink record = %+v", records[1])
	}
}

// captureHandler is a minimal slog.Handler that records every Record it
// receives so tests can assert both the level/message of each emit and
// the total number of emits across a window. The Manager logs through
// this handler when its Sink is nil, which lets tests drive the
// state-change semantics without wiring up an external Sink.
type captureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())

	return nil
}

func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureHandler) snapshot() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]slog.Record, len(h.records))
	copy(out, h.records)

	return out
}

func (h *captureHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return len(h.records)
}

func newManagerForTest() (*Manager, *captureHandler) {
	h := &captureHandler{}
	log := slog.New(h)

	return mustManager(log, Config{RepeatEvery: 0, PerKind: nil}, nil), h
}

// mustManager is the test-only helper that constructs a Manager and
// fails the test setup if the precondition checks fire. Real callers
// use the New constructor and surface the error through their startup
// error path.
func mustManager(log *slog.Logger, cfg Config, sink Sink) *Manager {
	m, err := newManager(log, cfg, sink)
	if err != nil {
		panic(err)
	}

	return m
}

func TestResolveEmitsAtNotifyLevelWarn(t *testing.T) {
	m, h := newManagerForTest()
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	m.notifyAt(context.Background(), now, slog.LevelWarn, "service-check", "target-one", "stalled")
	m.resolveAt(
		context.Background(),
		now.Add(time.Minute),
		"service-check",
		"target-one",
		"back to good",
	)

	records := h.snapshot()
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}

	resolve := records[1]
	if resolve.Level != slog.LevelWarn {
		t.Errorf("resolve level=%v, want WARN", resolve.Level)
	}

	wantMsg := "RECOVERED: back to good"
	if resolve.Message != wantMsg {
		t.Errorf("resolve message=%q, want %q", resolve.Message, wantMsg)
	}
}

func TestResolveEmitsAtNotifyLevelError(t *testing.T) {
	m, h := newManagerForTest()
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	m.notifyAt(
		context.Background(),
		now,
		slog.LevelError,
		"service-check",
		"target-two",
		"service status check failed",
	)
	m.resolveAt(
		context.Background(),
		now.Add(time.Minute),
		"service-check",
		"target-two",
		"service status check succeeded",
	)

	records := h.snapshot()
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}

	resolve := records[1]
	if resolve.Level != slog.LevelError {
		t.Errorf("resolve level=%v, want ERROR", resolve.Level)
	}

	wantMsg := "RECOVERED: service status check succeeded"
	if resolve.Message != wantMsg {
		t.Errorf("resolve message=%q, want %q", resolve.Message, wantMsg)
	}
}

func TestResolveOnUnknownKeyIsNoOp(t *testing.T) {
	m, h := newManagerForTest()
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	// Must not panic and must emit nothing: there is no active alert
	// for this (kind, key), so Resolve has no recovery to announce.
	m.resolveAt(context.Background(), now, "service-check", "never-fired", "spurious")

	if got := len(h.snapshot()); got != 0 {
		t.Errorf("emitted %d records on unknown-key Resolve, want 0", got)
	}
}

func TestResolveDoesNotDoublePrefixRecovered(t *testing.T) {
	m, h := newManagerForTest()
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	m.notifyAt(context.Background(), now, slog.LevelError, "kind", "key", "broken")
	// Caller has already added the prefix; Manager must not stack it.
	m.resolveAt(
		context.Background(),
		now.Add(time.Minute),
		"kind",
		"key",
		"RECOVERED: fixed itself",
	)

	records := h.snapshot()
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}

	if got := records[1].Message; got != "RECOVERED: fixed itself" {
		t.Errorf("resolve message=%q, want %q", got, "RECOVERED: fixed itself")
	}
}

// TestManager_StateChangeOnlyByDefault drives Notify many times across
// simulated time with RepeatEvery=0 and no per-kind override. Only the
// initial transition should emit; subsequent Notify calls collapse
// into the already-active state.
func TestManager_StateChangeOnlyByDefault(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)
	m := mustManager(log, Config{RepeatEvery: 0, PerKind: nil}, nil)

	start := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	for i := range 240 {
		now := start.Add(time.Duration(i) * time.Minute)
		m.notifyAt(
			context.Background(),
			now,
			slog.LevelWarn,
			"service-unavailable",
			"target-one",
			"stalled",
		)
	}

	if got := h.count(); got != 1 {
		t.Fatalf("expected exactly 1 emit (transition only), got %d", got)
	}
}

// TestManager_RepeatEveryGlobal drives Notify every minute for two
// hours with RepeatEvery=30m. Expect 4 emits: the transition at t=0,
// then repeats at t=30m, t=60m, t=90m. The Notify at t=120m is exactly
// at the next boundary; with our minute-stepped clock the boundary at
// t=120m is also a repeat tick, so we drive Notify for i in [0, 120) to
// land on 4 emits.
func TestManager_RepeatEveryGlobal(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)
	m := mustManager(log, Config{RepeatEvery: 30 * time.Minute, PerKind: nil}, nil)

	start := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	for i := range 120 {
		now := start.Add(time.Duration(i) * time.Minute)
		m.notifyAt(
			context.Background(),
			now,
			slog.LevelWarn,
			"service-unavailable",
			"target-one",
			"stalled",
		)
	}

	if got := h.count(); got != 4 {
		t.Fatalf("expected 4 emits (transition + 3 repeats), got %d", got)
	}
}

// TestManager_PerKindOverride verifies that the PerKind map
// short-circuits the global RepeatEvery on a per-alert-kind basis.
// PerKind says service-unavailable repeats every 24h, so during a 2h
// window only the transition emit fires. A different kind under the
// same window falls back to the 30m global cadence and emits 4 times.
func TestManager_PerKindOverride(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)

	m := mustManager(
		log,
		Config{
			RepeatEvery: 30 * time.Minute,
			PerKind: map[string]time.Duration{
				"service-unavailable": 24 * time.Hour,
			},
		},
		nil,
	)

	start := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	for i := range 120 {
		now := start.Add(time.Duration(i) * time.Minute)
		m.notifyAt(
			context.Background(),
			now,
			slog.LevelWarn,
			"service-unavailable",
			"target-one",
			"stalled",
		)
	}

	stalledCount := h.count()
	if stalledCount != 1 {
		t.Fatalf("service-unavailable with 24h override: expected 1 emit, got %d", stalledCount)
	}

	for i := range 120 {
		now := start.Add(time.Duration(i) * time.Minute)
		m.notifyAt(
			context.Background(),
			now,
			slog.LevelWarn,
			"check-failed",
			"target-one",
			"reconcile failed",
		)
	}

	totalCount := h.count()
	reconcileCount := totalCount - stalledCount
	if reconcileCount != 4 {
		t.Fatalf("check-failed using global 30m: expected 4 emits, got %d", reconcileCount)
	}
}

// TestManager_NotifyEventShape checks that Notify and Resolve update alert state.
func TestManager_NotifyEventShape(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)
	m := mustManager(log, Config{RepeatEvery: 0, PerKind: nil}, nil)

	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)
	m.Notify(
		context.Background(),
		Event{
			Now:     now,
			Level:   slog.LevelWarn,
			Kind:    "gateway-health",
			Key:     "wan0",
			Message: "WAN health check failed",
			Fields:  []slog.Attr{slog.String("interface", "wan0")},
		},
	)
	if !m.Active("gateway-health", "wan0") {
		t.Fatal("expected alert to be Active after Notify")
	}

	m.Resolve(context.Background(), "gateway-health", "wan0", "WAN health check recovered")
	if m.Active("gateway-health", "wan0") {
		t.Fatal("expected alert to be cleared after Resolve")
	}

	records := h.snapshot()
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}
}

// TestNullNotifier verifies the no-op Notifier degrades cleanly when
// alerting is disabled.
func TestNullNotifier(t *testing.T) {
	var n Notifier = NullNotifier{}
	n.Notify(context.Background(), Event{Kind: "k", Key: "v", Message: "m"})
	n.Resolve(context.Background(), "k", "v", "m")
	if n.Active("k", "v") {
		t.Fatal("NullNotifier.Active should always return false")
	}
}
