package gateway

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

type mockDaemonServer struct {
	mwanv1.UnimplementedMwanDaemonServer

	mu         sync.Mutex
	loadedHash string
	seq        uint64
	step       uint64
	metricsErr error
	configured bool
	available  bool
}

func (m *mockDaemonServer) GetConfigState(
	_ context.Context,
	_ *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return &mwanv1.GetConfigStateResponse{LoadedNetworkHash: m.loadedHash}, nil
}

func (m *mockDaemonServer) GetOVSRules(
	_ context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	return &mwanv1.GetOVSRulesResponse{Configured: true, Bridge: "br-wan"}, nil
}

func (m *mockDaemonServer) GetHealth(
	_ context.Context,
	_ *mwanv1.GetHealthRequest,
) (*mwanv1.GetHealthResponse, error) {
	return &mwanv1.GetHealthResponse{Ipv4Ok: true, Ipv6Ok: true}, nil
}

func (m *mockDaemonServer) GetCardMetrics(
	_ context.Context,
	_ *mwanv1.GetCardMetricsRequest,
) (*mwanv1.GetCardMetricsResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.metricsErr != nil {
		return nil, m.metricsErr
	}

	m.seq += m.step

	return &mwanv1.GetCardMetricsResponse{
		Configured:     m.configured,
		Available:      m.available,
		SampleSequence: m.seq,
	}, nil
}

func startMockClient(t *testing.T, srv *mockDaemonServer) *Client {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(grpcServer, srv)

	go func() {
		_ = grpcServer.Serve(listener)
	}()

	t.Cleanup(func() {
		grpcServer.Stop()
		_ = listener.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial bufconn: %v", err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	client := newClient(mwanv1.NewMwanDaemonClient(conn))
	client.pollInterval = time.Millisecond

	return client
}

func TestGatewayHashRulesHealthAndMetrics(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv := &mockDaemonServer{
		loadedHash: hash,
		seq:        10,
		step:       1,
		configured: true,
		available:  true,
	}
	client := startMockClient(t, srv)
	ctx := context.Background()

	if err := client.VerifyLoadedHash(ctx, hash); err != nil {
		t.Fatalf("VerifyLoadedHash matching hash: %v", err)
	}

	if err := client.VerifyLoadedHash(ctx, "deadbeef"); !errors.Is(err, ErrConfigHashMismatch) {
		t.Fatalf("expected ErrConfigHashMismatch, got %v", err)
	}

	rules, err := client.GetOVSRules(ctx)
	if err != nil || !rules.GetConfigured() {
		t.Fatalf("GetOVSRules: resp=%v err=%v", rules, err)
	}

	health, err := client.GetHealth(ctx)
	if err != nil || !health.GetIpv4Ok() || !health.GetIpv6Ok() {
		t.Fatalf("GetHealth: resp=%v err=%v", health, err)
	}

	resp, err := client.WaitFreshCardMetrics(ctx, 2)
	if err != nil || resp.GetSampleSequence() != 13 {
		t.Fatalf("WaitFreshCardMetrics(2): resp=%v err=%v", resp, err)
	}

	// Simulate an allowed gap during an explicit restart window.
	client.BeginRestartWindow()
	srv.mu.Lock()
	srv.metricsErr = errors.New("daemon restarting")
	srv.mu.Unlock()
	if _, err := client.ReadCardMetrics(ctx); err == nil {
		t.Fatal("expected error during restart")
	}

	srv.mu.Lock()
	srv.metricsErr = nil
	srv.seq = 1
	srv.mu.Unlock()
	client.EndRestartWindow()
	if _, err := client.ReadCardMetrics(ctx); err != nil {
		t.Fatalf("first read after restart window should accept sequence reset: %v", err)
	}

	// Outside a restart window, a jump > 1 must fail.
	srv.mu.Lock()
	srv.step = 5
	srv.mu.Unlock()
	if _, err := client.ReadCardMetrics(ctx); !errors.Is(err, ErrUnexpectedCounterGap) {
		t.Fatalf("expected ErrUnexpectedCounterGap, got %v", err)
	}
}
