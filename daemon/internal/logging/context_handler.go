package logging

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/tracing"
)

// ContextHandler copies the trace attributes held on a context onto every
// record before passing it on. It exists so call sites log with the ordinary
// slog methods and still produce correlated records: without it every call
// site would have to repeat the identifiers by hand.
type ContextHandler struct {
	next slog.Handler
	// fallbackLog reports a record the wrapped handler failed to write. It
	// writes through its own handler rather than this one, so reporting a
	// failure never re-enters the handler that just failed.
	fallbackLog *slog.Logger
}

// NewContextHandler wraps next for daemon loggers built by logging.New so
// trace identifiers stored on a context are attached to every log record.
//
// Level checks, attribute derivation, and group scoping delegate to next so
// next keeps its configured level, format, and output sink. If next.Handle
// returns an error, the failure is logged as JSON to stdout through an
// independent fallback handler that never re-enters next.
//
// Example:
//
//	Input:  JSON slog handler writing to stderr wrapped at daemon startup
//	Output: ContextHandler that stamps trace_id and span_id on records.
func NewContextHandler(next slog.Handler) *ContextHandler {
	return newContextHandler(next, StdoutJSON())
}

// newContextHandler wraps next and reports its write failures through
// fallback, which must not lead back to next.
func newContextHandler(next, fallback slog.Handler) *ContextHandler {
	return &ContextHandler{next: next, fallbackLog: slog.New(fallback)}
}

// Enabled checks whether the wrapped handler accepts records at level during
// daemon structured logging calls.
//
// It delegates directly to the wrapped handler without inspecting context
// trace attributes so tracing never changes log-level filtering.
//
// Example:
//
//	Input:  DEBUG record when daemon log level is INFO
//	Output: false returned directly from the wrapped handler.
func (h *ContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

// Handle attaches trace attributes from ctx and forwards record to the
// wrapped handler during daemon logging calls.
//
// When trace attributes exist on ctx, Handle clones the [slog.Record] before
// appending so sibling handlers sharing the backing array are not mutated.
// If the wrapped handler fails, Handle logs a warning to the fallback stdout
// JSON logger and returns a wrapped error.
//
// Example:
//
//	Input:  INFO record under trace_id 4a2f... during GetHealth RPC
//	Output: JSON log line emitted with trace_id and span_id attached.
func (h *ContextHandler) Handle(ctx context.Context, record slog.Record) error {
	if attrs := tracing.AttrsFromContext(ctx); len(attrs) > 0 {
		cloned := record.Clone()
		cloned.AddAttrs(attrs...)
		record = cloned
	}

	if err := h.next.Handle(ctx, record); err != nil {
		h.fallbackLog.WarnContext(
			ctx,
			"log record not written",
			"message",
			record.Message,
			"level",
			record.Level.String(),
			"err",
			err,
		)

		return fmt.Errorf("write log record: %w", err)
	}

	return nil
}

// WithAttrs derives a child ContextHandler carrying persistent attributes
// when a subsystem calls [slog.Logger.With].
//
// The returned handler keeps the same fallback logger and continues reading
// trace attributes from each log call's context.
//
// Example:
//
//	Input:  component="bgp" attribute added for BGP speaker logs
//	Output: child ContextHandler that emits component="bgp" plus trace_id.
func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{next: h.next.WithAttrs(attrs), fallbackLog: h.fallbackLog}
}

// WithGroup derives a child ContextHandler scoped under name when a
// subsystem groups structured log fields.
//
// The returned handler keeps the same fallback logger and continues attaching
// context trace attributes on every Handle call.
//
// Example:
//
//	Input:  group name "peer" for BGP neighbor diagnostics
//	Output: child ContextHandler nesting subsequent fields under "peer".
func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{next: h.next.WithGroup(name), fallbackLog: h.fallbackLog}
}
