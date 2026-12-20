package api

import (
	"context"
	"log/slog"
	"path"
	"strings"

	"goodkind.io/mwan/daemon/internal/tracing"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

var traceMetadataKeys = []string{
	"x-trace-id",
	"trace-id",
	"trace_id",
}

// tracedRPCKey marks a context whose RPC traceStatsHandler traced. Its value
// is the RPC's full method name.
type tracedRPCKey struct{}

// traceStatsHandler gives every unary RPC of the registered services a trace
// context and logs when the RPC starts and finishes. The context TagRPC
// returns is the one grpc hands the method handler, so the handler logs with
// the same trace ID as these two records.
//
// It is a grpc stats handler rather than a unary interceptor because
// grpc.UnaryServerInterceptor is declared in terms of any, and the
// no_any_or_empty_interface analyzer rejects any in every signature this
// module writes. Streaming RPCs and methods outside the registered services
// are left untouched, which is the set a unary interceptor never saw.
type traceStatsHandler struct {
	logger       *slog.Logger
	unaryMethods map[string]struct{}
}

// newTraceStatsHandler builds the handler for the unary methods of services.
func newTraceStatsHandler(
	logger *slog.Logger,
	services ...*grpc.ServiceDesc,
) *traceStatsHandler {
	unaryMethods := make(map[string]struct{})

	for _, service := range services {
		for _, method := range service.Methods {
			unaryMethods["/"+service.ServiceName+"/"+method.MethodName] = struct{}{}
		}
	}

	return &traceStatsHandler{logger: logger, unaryMethods: unaryMethods}
}

// TagRPC attaches incoming or freshly generated trace identifiers to ctx
// when gRPC begins handling a registered unary method.
//
// Non-unary or unregistered methods receive ctx unchanged. Registered unary
// methods receive a derived context carrying trace_id, operation, span_id,
// and tracedRPCKey so HandleRPC and the RPC handler log under one trace.
//
// Example:
//
//	Input:  unary gRPC GetHealth call with no incoming x-trace-id header
//	Output: derived context carrying a new trace_id and span_id.
func (h *traceStatsHandler) TagRPC(
	ctx context.Context,
	info *stats.RPCTagInfo,
) context.Context {
	if _, unary := h.unaryMethods[info.FullMethodName]; !unary {
		return ctx
	}

	methodName := path.Base(info.FullMethodName)
	traceID := incomingTraceID(ctx)
	if traceID == "" {
		traceID = tracing.NewID()
	}

	ctx = tracing.WithTraceID(ctx, traceID)
	ctx = tracing.WithOperation(ctx, methodName)
	ctx, _ = tracing.StartTrace(ctx, "", methodName)

	return context.WithValue(ctx, tracedRPCKey{}, info.FullMethodName)
}

// HandleRPC logs start and completion records for unary RPCs marked by
// TagRPC during gRPC stats callbacks.
//
// On *stats.Begin it logs rpc_method, peer_addr, and transport; on
// *stats.End it logs rpc_method, grpc_code, and duration_ms. Contexts
// without tracedRPCKey are ignored without logging.
//
// Example:
//
//	Input:  unary gRPC GetStatus finishes after 12ms with status OK
//	Output: INFO log emitted with rpc_method, grpc_code OK, duration_ms 12.
func (h *traceStatsHandler) HandleRPC(ctx context.Context, rpcStats stats.RPCStats) {
	fullMethod, traced := ctx.Value(tracedRPCKey{}).(string)
	if !traced {
		return
	}

	log := tracing.Logger(ctx, h.logger)
	switch event := rpcStats.(type) {
	case *stats.Begin:
		peerAddr := ""
		transport := ""
		if peerInfo, ok := peer.FromContext(ctx); ok && peerInfo.Addr != nil {
			peerAddr = peerInfo.Addr.String()
			transport = peerInfo.Addr.Network()
		}

		log.InfoContext(
			ctx,
			"grpc request started",
			"rpc_method",
			fullMethod,
			"peer_addr",
			peerAddr,
			"transport",
			transport,
		)
	case *stats.End:
		log.InfoContext(
			ctx,
			"grpc request finished",
			"rpc_method",
			fullMethod,
			"grpc_code",
			status.Code(event.Error).String(),
			"duration_ms",
			event.EndTime.Sub(event.BeginTime).Milliseconds(),
		)
	}
}

// TagConn implements grpc/stats.Handler for connection lifecycle callbacks
// on the daemon gRPC server.
//
// Because traceStatsHandler scopes tracing to individual unary RPCs rather
// than TCP or Unix connections, TagConn returns ctx unchanged with no
// allocations or side effects.
//
// Example:
//
//	Input:  new Unix socket client connects to /run/mwan-daemon.sock
//	Output: connection context returned unchanged without trace fields.
func (h *traceStatsHandler) TagConn(
	ctx context.Context,
	_ *stats.ConnTagInfo,
) context.Context {
	return ctx
}

// HandleConn implements grpc/stats.Handler for connection stats events on
// the daemon gRPC server.
//
// Connection-level events are intentionally ignored because per-RPC start
// and finish records in HandleRPC already capture peer address and
// transport.
//
// Example:
//
//	Input:  TCP client disconnects from [::]:50052
//	Output: event ignored with no log record emitted.
func (h *traceStatsHandler) HandleConn(context.Context, stats.ConnStats) {}

func incomingTraceID(ctx context.Context) string {
	metadataMap, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}

	for _, key := range traceMetadataKeys {
		values := metadataMap.Get(key)
		for _, value := range values {
			trimmed := strings.TrimSpace(value)
			if trimmed != "" {
				return trimmed
			}
		}
	}

	return ""
}
