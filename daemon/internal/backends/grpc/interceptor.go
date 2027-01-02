package grpc

import (
	"context"
	"log/slog"
	"path"

	"goodkind.io/gklog/correlation"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

const rpcAttrCapacity = 4

// tracedRPCKey marks a context traced by traceStatsHandler.
type tracedRPCKey struct{}

type traceStatsHandler struct {
	logger       *slog.Logger
	unaryMethods map[string]struct{}
}

func newTraceStatsHandler(
	logger *slog.Logger,
	services ...*googlegrpc.ServiceDesc,
) *traceStatsHandler {
	unaryMethods := make(map[string]struct{})

	for _, service := range services {
		for _, method := range service.Methods {
			unaryMethods["/"+service.ServiceName+"/"+method.MethodName] = struct{}{}
		}
	}

	return &traceStatsHandler{logger: logger, unaryMethods: unaryMethods}
}

func (h *traceStatsHandler) TagRPC(
	ctx context.Context,
	info *stats.RPCTagInfo,
) context.Context {
	if _, unary := h.unaryMethods[info.FullMethodName]; !unary {
		return ctx
	}

	methodName := path.Base(info.FullMethodName)
	corr := correlation.FromIncomingMetadata(ctx).Child().WithIdentityAttributes(
		correlation.IdentityAttribute{
			Key:   "operation",
			Value: methodName,
		},
	)
	ctx = correlation.WithContext(ctx, corr)

	return context.WithValue(ctx, tracedRPCKey{}, info.FullMethodName)
}

func (h *traceStatsHandler) HandleRPC(ctx context.Context, rpcStats stats.RPCStats) {
	fullMethod, traced := ctx.Value(tracedRPCKey{}).(string)
	if !traced {
		return
	}

	switch event := rpcStats.(type) {
	case *stats.Begin:
		peerAddr := ""
		transport := ""
		if peerInfo, ok := peer.FromContext(ctx); ok && peerInfo.Addr != nil {
			peerAddr = peerInfo.Addr.String()
			transport = peerInfo.Addr.Network()
		}

		h.logger.InfoContext(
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
		h.logger.InfoContext(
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

func (h *traceStatsHandler) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (h *traceStatsHandler) HandleConn(context.Context, stats.ConnStats) {}

func enrichRPCContext(ctx context.Context) context.Context {
	peerInfo, _ := peer.FromContext(ctx)
	metadataMap, _ := metadata.FromIncomingContext(ctx)
	attrs := make([]correlation.IdentityAttribute, 0, rpcAttrCapacity)
	if peerInfo != nil && peerInfo.Addr != nil {
		attrs = append(
			attrs,
			correlation.IdentityAttribute{Key: "peer_addr", Value: peerInfo.Addr.String()},
			correlation.IdentityAttribute{Key: "transport", Value: peerInfo.Addr.Network()},
		)
	}

	if authorityValues := metadataMap.Get(":authority"); len(authorityValues) > 0 {
		attrs = append(
			attrs,
			correlation.IdentityAttribute{Key: "grpc_authority", Value: authorityValues[0]},
		)
	}

	if len(attrs) == 0 {
		return ctx
	}

	corr := correlation.FromContext(ctx).WithIdentityAttributes(attrs...)

	return correlation.WithContext(ctx, corr)
}
