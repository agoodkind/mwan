package notify

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/testsmtp"
)

func TestNotifyDeliversConfiguredAlert(t *testing.T) {
	t.Parallel()
	server := testsmtp.Start(t)
	const recipient = "recipient@example.com"
	manager, err := New(
		EmailConfig{
			AlertEmail:    recipient,
			SubjectPrefix: "[gateway]",
			MinLevel:      "ERROR",
			MsmtprcPath:   server.Path,
		},
		Config{},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		"mwan-daemon",
	)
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
	accepted := server.Next(t)
	message, err := mail.ReadMessage(bytes.NewReader(accepted))
	if err != nil {
		t.Fatal(err)
	}

	if got := message.Header.Get("To"); got != recipient {
		t.Fatalf("To = %q, want %q", got, recipient)
	}

	const subject = "[gateway] ERROR: WAN probe failed"
	if got := message.Header.Get("Subject"); got != subject {
		t.Fatalf("Subject = %q, want %q", got, subject)
	}

	if html := testsmtp.HTML(t, accepted); !strings.Contains(html, "mwan-daemon") {
		t.Fatal("alert email omitted the caller name")
	}
}

func recordFromAttrs(msg string, attrs ...slog.Attr) slog.Record {
	r := slog.NewRecord(time.Date(2026, 5, 6, 22, 33, 6, 0, time.UTC), slog.LevelError, msg, 0)
	r.AddAttrs(attrs...)

	return r
}

func TestBuildEmailBodyShape(t *testing.T) {
	t.Parallel()
	r := recordFromAttrs(
		"Service status check failed",
		slog.String("daemon", "mwan-daemon"),
		slog.String("role", "wan"),
		slog.String("iface", "mbrains"),
		slog.String("trace", "4df84777"),
		slog.String("phase", "periodic-reconcile"),
		slog.String("module", "service-check"),
		slog.String(
			"err",
			"ssh agoodkind@host: exit status 255 (stderr=\"Permission denied (publickey)\")",
		),
		slog.String("level", "ERROR"),
	)
	bound := []slog.Attr{
		slog.String("build", "bcf4019"),
		slog.String("commit", "bcf4019"),
		slog.String("dirty", "dirty"),
		slog.String("binhash", "b80490fd54b5"),
	}

	got := BuildEmailBody(r, bound)
	want := "Service status check failed\n\n" +
		"What:    ssh agoodkind@host: exit status 255\n" +
		"         stderr: Permission denied (publickey)\n\n" +
		"Where:   iface=mbrains, role=wan, daemon=mwan-daemon, phase=periodic-reconcile\n\n" +
		"Trace:   4df84777    Build: bcf4019 (dirty) binhash=b80490fd54b5"

	if got != want {
		t.Fatalf("body mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestBuildEmailBodyMissingOptionalWhere(t *testing.T) {
	t.Parallel()
	r := recordFromAttrs(
		"route lost",
		slog.String("role", "wan"),
		slog.String("phase", "periodic-reconcile"),
		slog.String("trace", "abc123"),
	)

	got := BuildEmailBody(r, nil)
	if !strings.Contains(got, "Where:   role=wan, phase=periodic-reconcile") {
		t.Fatalf("Where line missing or malformed:\n%s", got)
	}

	if strings.Contains(got, "iface=") || strings.Contains(got, "daemon=") {
		t.Fatalf("absent keys leaked into body:\n%s", got)
	}
}

func TestBuildEmailBodyExtraKey(t *testing.T) {
	t.Parallel()
	r := recordFromAttrs(
		"probe failed",
		slog.String("iface", "wan0"),
		slog.String("remote_addr", "10.0.0.1"),
		slog.String("trace", "deadbeef"),
		slog.String("commit", "abc1234"),
	)

	got := BuildEmailBody(r, nil)
	if !strings.Contains(got, "Remote_addr: 10.0.0.1") {
		t.Fatalf("extra key not rendered:\n%s", got)
	}

	traceIdx := strings.Index(got, "Trace:")
	extraIdx := strings.Index(got, "Remote_addr:")
	if traceIdx < 0 || extraIdx < 0 || traceIdx > extraIdx {
		t.Fatalf("section order wrong (trace=%d extra=%d):\n%s", traceIdx, extraIdx, got)
	}
}

func TestBuildEmailBodyErrWithoutStderr(t *testing.T) {
	t.Parallel()
	r := recordFromAttrs("dial failed", slog.String("err", "context deadline exceeded"))

	got := BuildEmailBody(r, nil)
	if !strings.Contains(got, "What:    context deadline exceeded") {
		t.Fatalf("plain err not rendered cleanly:\n%s", got)
	}

	if strings.Contains(got, "stderr:") {
		t.Fatalf("synthetic stderr line emitted for err without stderr=:\n%s", got)
	}
}

func TestBuildEmailBodyDropsSubjectAndFooterDups(t *testing.T) {
	t.Parallel()
	r := recordFromAttrs(
		"alert",
		slog.String("level", "ERROR"),
		slog.String("module", "service-check"),
		slog.String("time", "2026-05-06T22:33:06-07:00"),
		slog.String("caller", "agent.go:42"),
		slog.String("trace", "t1"),
	)

	got := BuildEmailBody(r, nil)

	for _, key := range []string{
		"level:",
		"Level:",
		"module:",
		"Module:",
		"time:",
		"Time:",
		"caller:",
		"Caller:",
	} {
		if strings.Contains(got, key) {
			t.Fatalf("dropped key %q leaked into body:\n%s", key, got)
		}
	}
}

// captureHandler is a minimal slog.Handler that records every Record it
// receives so tests can assert both the level/message of each emit and
// the total number of emits across a window. The Manager logs through
// this handler when its Sink is nil, which lets tests drive the
// state-change semantics without wiring up an email Sender.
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
// callers are constructed without an [email] section.
func TestNullNotifier(t *testing.T) {
	var n Notifier = NullNotifier{}
	n.Notify(context.Background(), Event{Kind: "k", Key: "v", Message: "m"})
	n.Resolve(context.Background(), "k", "v", "m")
	if n.Active("k", "v") {
		t.Fatal("NullNotifier.Active should always return false")
	}
}
