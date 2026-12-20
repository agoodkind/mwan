// Package tracing carries log attributes on a context so that every record a
// call path emits shares one set of identifiers. The daemon has no tracing
// backend; the attributes reach the operator only through the log, so they are
// [slog.Attr] values from the moment they are set.
package tracing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"maps"
)

const (
	// TraceIDKey names the identifier shared by every record of one traced
	// call path. StartTrace reuses the one already in the context, so a
	// nested span keeps the outermost caller's value.
	TraceIDKey = "trace_id"
	// SpanIDKey names the identifier of a single StartTrace call. Each call
	// mints a fresh one.
	SpanIDKey = "span_id"
	// ParentSpanIDKey names the span that was current when this one started.
	// It is absent on the outermost span.
	ParentSpanIDKey = "parent_span_id"
	// ComponentKey names the subsystem that owns the span.
	ComponentKey = "component"
	// OperationKey names the work the span performs.
	OperationKey = "operation"
	// EventKey names a point of interest inside an operation, for call paths
	// that mark progress without starting a span.
	EventKey = "event"
)

type contextKey struct{}

type traceContext struct {
	attrs map[string]slog.Attr
}

// Span reports the identifiers StartTrace assigned, for a caller that must
// record or forward them rather than read them back out of the context.
type Span struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
}

// NewID generates a random 64-bit hexadecimal trace or span identifier when
// StartTrace opens a new daemon operation span.
//
// It reads 8 bytes from crypto/rand and hex-encodes them; if the random
// source fails, it returns a 16-character all-zero string rather than
// aborting the traced operation.
//
// Example:
//
//	Input:  new gRPC GetStatus request arrives without a trace_id
//	Output: 16-character hex string such as "9f4c2b1a8e7d6c5b".
func NewID() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])

	return hex.EncodeToString(buf[:])
}

// WithAttrs attaches keyed [slog.Attr] values to ctx for downstream daemon
// loggers and tracing interceptors.
//
// Existing context attributes are copied into a new map so parent contexts
// stay immutable. Repeated keys overwrite earlier values and empty keys are
// skipped; passing zero attributes returns ctx unchanged.
//
// Example:
//
//	Input:  context plus attribute iface="enatt0"
//	Output: derived context emitting iface="enatt0" on subsequent logs.
func WithAttrs(ctx context.Context, attrs ...slog.Attr) context.Context {
	if len(attrs) == 0 {
		return ctx
	}

	current := fromContext(ctx)
	merged := make(map[string]slog.Attr, len(current.attrs)+len(attrs))
	maps.Copy(merged, current.attrs)

	for _, attr := range attrs {
		if attr.Key == "" {
			continue
		}

		merged[attr.Key] = attr
	}

	return context.WithValue(ctx, contextKey{}, traceContext{attrs: merged})
}

// WithTraceID stores an externally provided trace identifier on ctx when an
// incoming gRPC request carries x-trace-id metadata.
//
// Passing an empty string returns ctx unchanged so existing trace metadata
// is not overwritten.
//
// Example:
//
//	Input:  incoming RPC metadata x-trace-id "ab12cd34ef567890"
//	Output: context carrying trace_id="ab12cd34ef567890" for child spans.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	if traceID == "" {
		return ctx
	}

	return WithAttrs(ctx, slog.String(TraceIDKey, traceID))
}

// WithOperation sets the operation attribute on ctx when a daemon workflow
// annotates an existing span without opening a child span.
//
// Passing an empty operation leaves ctx unchanged.
//
// Example:
//
//	Input:  existing controller span annotated with operation "reconcile"
//	Output: context carrying operation="reconcile" on subsequent logs.
func WithOperation(ctx context.Context, operation string) context.Context {
	if operation == "" {
		return ctx
	}

	return WithAttrs(ctx, slog.String(OperationKey, operation))
}

// WithEvent sets the event attribute on ctx to mark a milestone inside a
// traced daemon operation.
//
// Passing an empty event leaves ctx unchanged.
//
// Example:
//
//	Input:  active probe span annotated with event "carrier_lost"
//	Output: context carrying event="carrier_lost" on subsequent logs.
func WithEvent(ctx context.Context, event string) context.Context {
	if event == "" {
		return ctx
	}

	return WithAttrs(ctx, slog.String(EventKey, event))
}

// StartTrace opens a trace span on ctx when an RPC handler, controller loop,
// or probe begins a new unit of work, returning the derived context and Span.
//
// If ctx already carries a trace_id, StartTrace preserves it and records the
// previous span_id as parent_span_id; otherwise it mints a new 64-bit hex
// trace_id. Each call mints a fresh span_id and omits empty component or
// operation strings rather than logging blank attributes.
//
// Example:
//
//	Input:  gRPC GetHealth call with component "api" and no parent span
//	Output: context and Span with fresh trace_id and span_id attached.
func StartTrace(ctx context.Context, component string, operation string) (
	context.Context,
	Span,
) {
	traceID := TraceID(ctx)
	if traceID == "" {
		traceID = NewID()
	}

	parentSpanID := SpanID(ctx)
	spanID := NewID()
	attrs := []slog.Attr{
		slog.String(TraceIDKey, traceID),
		slog.String(SpanIDKey, spanID),
	}
	if parentSpanID != "" {
		attrs = append(attrs, slog.String(ParentSpanIDKey, parentSpanID))
	}

	if component != "" {
		attrs = append(attrs, slog.String(ComponentKey, component))
	}

	if operation != "" {
		attrs = append(attrs, slog.String(OperationKey, operation))
	}

	ctx = WithAttrs(ctx, attrs...)

	return ctx, Span{
		TraceID:      traceID,
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
	}
}

// AttrsFromContext extracts trace attributes from ctx in deterministic key
// order when logging.ContextHandler formats a log record.
//
// Well-known keys (trace_id, span_id, parent_span_id, component, operation,
// event) appear first in that fixed order, followed by any extra attributes.
// Returns nil when ctx carries no trace attributes.
//
// Example:
//
//	Input:  context with trace_id, span_id, and component="api"
//	Output: ordered slice starting with trace_id, span_id, component.
func AttrsFromContext(ctx context.Context) []slog.Attr {
	current := fromContext(ctx)
	if len(current.attrs) == 0 {
		return nil
	}

	keys := []string{
		TraceIDKey,
		SpanIDKey,
		ParentSpanIDKey,
		ComponentKey,
		OperationKey,
		EventKey,
	}
	out := make([]slog.Attr, 0, len(current.attrs))
	seen := make(map[string]struct{}, len(current.attrs))

	for _, key := range keys {
		attr, ok := current.attrs[key]
		if !ok {
			continue
		}

		out = append(out, attr)
		seen[key] = struct{}{}
	}

	for key, attr := range current.attrs {
		if _, ok := seen[key]; ok {
			continue
		}

		out = append(out, attr)
	}

	return out
}

// Logger returns a [slog.Logger] enriched with all trace attributes stored
// on ctx for daemon subsystems that log without passing ctx on every call.
//
// A nil base returns nil, and a context with no trace attributes returns
// base unchanged so callers do not need nil or empty checks.
//
// Example:
//
//	Input:  traced gRPC context and daemon base logger
//	Output: derived logger stamping trace_id and span_id on every record.
func Logger(ctx context.Context, base *slog.Logger) *slog.Logger {
	if base == nil {
		return nil
	}

	attrs := AttrsFromContext(ctx)
	if len(attrs) == 0 {
		return base
	}

	args := make([]any, 0, len(attrs))
	for _, attr := range attrs {
		args = append(args, attr)
	}

	return base.With(args...)
}

// TraceID reads the active trace identifier from ctx for gRPC response
// trailers and child-span correlation.
//
// Returns the stored trace_id string, or an empty string when ctx has no
// active trace.
//
// Example:
//
//	Input:  context from StartTrace during GetBGPStatus RPC
//	Output: 16-character hex trace_id echoed in x-trace-id response header.
func TraceID(ctx context.Context) string {
	return stringValue(ctx, TraceIDKey)
}

// SpanID reads the innermost span identifier from ctx when StartTrace links
// a nested operation to its parent span.
//
// Returns the stored span_id string, or an empty string when no span is
// active on ctx.
//
// Example:
//
//	Input:  active RPC context before starting a nested BGP status span
//	Output: current span_id recorded as parent_span_id on the child span.
func SpanID(ctx context.Context) string {
	return stringValue(ctx, SpanIDKey)
}

func fromContext(ctx context.Context) traceContext {
	if ctx == nil {
		return traceContext{attrs: map[string]slog.Attr{}}
	}

	current, ok := ctx.Value(contextKey{}).(traceContext)
	if !ok {
		return traceContext{attrs: map[string]slog.Attr{}}
	}

	if current.attrs == nil {
		current.attrs = map[string]slog.Attr{}
	}

	return current
}

func stringValue(ctx context.Context, key string) string {
	current := fromContext(ctx)
	attr, ok := current.attrs[key]
	if !ok {
		return ""
	}

	return attr.Value.String()
}
