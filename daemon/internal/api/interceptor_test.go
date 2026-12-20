package api

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/tracing"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

func TestTraceStatsHandlerUsesIncomingTraceID(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buffer, nil)).
		With(
			slog.String(tracing.ComponentKey, "api"),
		)

	listener := bufconn.Listen(bufSize)
	server := grpc.NewServer(
		grpc.StatsHandler(newTraceStatsHandler(logger, &mwanv1.MwanDaemon_ServiceDesc)),
	)
	mwanv1.RegisterMwanDaemonServer(server, NewServer(testLogger(t), Dependencies{}))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop() })

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	client := mwanv1.NewMwanDaemonClient(conn)
	ctx := metadata.NewOutgoingContext(
		context.Background(),
		metadata.Pairs("x-trace-id", "trace-abc"),
	)
	if _, err := client.GetConfigState(ctx, &mwanv1.GetConfigStateRequest{}); err != nil {
		t.Fatal(err)
	}

	// The finish record is written after the response is sent, so the client
	// can return first. GracefulStop waits for the RPC to end, which orders the
	// read below after both records.
	server.GracefulStop()

	output := buffer.String()
	if !strings.Contains(output, "trace_id=trace-abc") {
		t.Fatalf("output=%q", output)
	}

	if !strings.Contains(output, "grpc request started") {
		t.Fatalf("output=%q", output)
	}

	if !strings.Contains(output, "rpc_method=/mwan.v1.MwanDaemon/GetConfigState") {
		t.Fatalf("output=%q", output)
	}

	if !strings.Contains(output, "grpc request finished") ||
		!strings.Contains(output, "grpc_code=OK") {
		t.Fatalf("output=%q", output)
	}
}
