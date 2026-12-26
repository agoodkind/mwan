package logging

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/gklog"
	"goodkind.io/gklog/correlation"
)

type captureHandler struct {
	attrs []slog.Attr
	last  *map[string]string
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, record slog.Record) error {
	out := make(map[string]string)

	for _, attr := range h.attrs {
		out[attr.Key] = attr.Value.String()
	}

	record.Attrs(func(attr slog.Attr) bool {
		out[attr.Key] = attr.Value.String()

		return true
	})
	*h.last = out

	return nil
}

func (h *captureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &captureHandler{
		attrs: append(append([]slog.Attr(nil), h.attrs...), attrs...),
		last:  h.last,
	}
}

func (h *captureHandler) WithGroup(_ string) slog.Handler {
	return &captureHandler{
		attrs: append([]slog.Attr(nil), h.attrs...),
		last:  h.last,
	}
}

func TestNewLoggerAddsCorrelationAttrs(t *testing.T) {
	t.Parallel()

	var last map[string]string
	capture := &captureHandler{last: &last}
	logger, closer := New(Config{
		BuildVersion: "test-build",
		Handlers:     []slog.Handler{capture},
	})
	t.Cleanup(func() { _ = closer.Close() })

	corr := correlation.New("").WithIdentityAttributes(correlation.IdentityAttribute{
		Key:   "operation",
		Value: "ping",
	})
	ctx := correlation.WithContext(context.Background(), corr)

	logger.InfoContext(ctx, "hello", "key", "value")

	if last["trace_id"] != string(corr.TraceID) {
		t.Fatalf("trace_id=%q, want %q", last["trace_id"], corr.TraceID)
	}

	if last["span_id"] != string(corr.SpanID) {
		t.Fatalf("span_id=%q, want %q", last["span_id"], corr.SpanID)
	}

	if last["operation"] != "ping" {
		t.Fatalf("operation=%q, want ping", last["operation"])
	}

	if last["build"] != "test-build" {
		t.Fatalf("build=%q, want test-build", last["build"])
	}

	if last["key"] != "value" {
		t.Fatalf("key=%q, want value", last["key"])
	}
}

func TestTextHandlerPreservesWithAttrsAndGroups(t *testing.T) {
	t.Parallel()

	var builder strings.Builder
	logger := slog.New(gklog.NewTextHandler(&builder, "[mwan]")).With("trace_id", "trace-456").
		WithGroup(
			"rpc",
		)

	logger.Info("hello", "code", "OK")

	output := builder.String()
	if !strings.Contains(output, "trace_id=trace-456") {
		t.Fatalf("output=%q", output)
	}

	if !strings.Contains(output, "rpc.code=OK") {
		t.Fatalf("output=%q", output)
	}
}

func TestNewLoggerAppliesCorrelationHandler(t *testing.T) {
	t.Parallel()

	logger, _ := New(Config{BuildVersion: "test-build"})

	corr := correlation.New("").WithIdentityAttributes(correlation.IdentityAttribute{
		Key:   "operation",
		Value: "noop",
	})
	ctx := correlation.WithContext(context.Background(), corr)

	// Smoke test only. The dedicated handler test above checks exact attrs.
	logger.With("discard", io.Discard).InfoContext(ctx, "probe")
}

// TestNewWritesToFile checks the project's adapter wires the gklog
// FileJSON constructor through to disk and that the closer flushes the
// underlying lumberjack writer.
func TestNewWritesToFile(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "agent.log")
	log, closer := New(Config{
		BuildVersion: "test-version",
		Handlers:     []slog.Handler{FileJSON(p)},
	})
	if log == nil {
		t.Fatal("nil logger")
	}

	log.Info("probe", "k", "v")
	if err := closer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if _, err := os.Stat(p); err != nil {
		t.Fatalf("log file: %v", err)
	}
}

// TestNewEmptyHandlers exercises the no-handlers degenerate case the
// adapter inherits from gklog.
func TestNewEmptyHandlers(t *testing.T) {
	t.Parallel()
	log, closer := New(Config{BuildVersion: "test"})
	if log == nil {
		t.Fatal("nil logger")
	}

	if err := closer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}
