package gateway

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

type fakeDaemonClient struct {
	mwanv1.MwanDaemonClient

	forwardingFn func(context.Context, *mwanv1.GetForwardingStatusRequest) (
		*mwanv1.GetForwardingStatusResponse,
		error,
	)
	healthFn func(context.Context, *mwanv1.GetHealthRequest) (*mwanv1.GetHealthResponse, error)
}

func (f *fakeDaemonClient) GetForwardingStatus(
	ctx context.Context,
	req *mwanv1.GetForwardingStatusRequest,
	_ ...grpc.CallOption,
) (*mwanv1.GetForwardingStatusResponse, error) {
	return f.forwardingFn(ctx, req)
}

func (f *fakeDaemonClient) GetHealth(
	ctx context.Context,
	req *mwanv1.GetHealthRequest,
	_ ...grpc.CallOption,
) (*mwanv1.GetHealthResponse, error) {
	return f.healthFn(ctx, req)
}

func upForwarding(
	context.Context,
	*mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
		Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_UP,
	}, nil
}

func TestWaitHealthyWaitsForAllWANs(t *testing.T) {
	t.Parallel()

	var healthCalls atomic.Int32
	client := &Client{
		rpc: &fakeDaemonClient{
			forwardingFn: upForwarding,
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				call := healthCalls.Add(1)
				if call == 1 {
					return &mwanv1.GetHealthResponse{
						WanInterfaces: []*mwanv1.WANStatus{
							{
								Name:          "isp-a",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: true,
							},
							{
								Name:          "isp-b",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: false,
							},
						},
					}, nil
				}

				return &mwanv1.GetHealthResponse{
					WanInterfaces: []*mwanv1.WANStatus{
						{
							Name:          "isp-a",
							LinkUp:        true,
							Ipv4Reachable: true,
							Ipv6Reachable: true,
						},
						{
							Name:          "isp-b",
							LinkUp:        true,
							Ipv4Reachable: true,
							Ipv6Reachable: true,
						},
					},
				}, nil
			},
		},
		logger:     slog.New(slog.DiscardHandler),
		pollPeriod: time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	if err := client.WaitHealthy(ctx); err != nil {
		t.Fatalf("WaitHealthy() unexpected error: %v", err)
	}

	if got := healthCalls.Load(); got != 2 {
		t.Fatalf("GetHealth calls = %d, want 2", got)
	}
}

func TestWaitHealthyRejectsUnhealthyStates(t *testing.T) {
	t.Parallel()

	errRPC := errors.New("rpc unavailable")

	tests := []struct {
		name         string
		forwardingFn func(context.Context, *mwanv1.GetForwardingStatusRequest) (
			*mwanv1.GetForwardingStatusResponse,
			error,
		)
		healthFn func(context.Context, *mwanv1.GetHealthRequest) (
			*mwanv1.GetHealthResponse,
			error,
		)
	}{
		{
			name: "forwarding ipv6 down",
			forwardingFn: func(
				context.Context,
				*mwanv1.GetForwardingStatusRequest,
			) (*mwanv1.GetForwardingStatusResponse, error) {
				return &mwanv1.GetForwardingStatusResponse{
					Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
					Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_DOWN,
				}, nil
			},
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				return nil, errRPC
			},
		},
		{
			name:         "no wan interfaces reported",
			forwardingFn: upForwarding,
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				return &mwanv1.GetHealthResponse{WanInterfaces: nil}, nil
			},
		},
		{
			name:         "wan link down",
			forwardingFn: upForwarding,
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				return &mwanv1.GetHealthResponse{
					WanInterfaces: []*mwanv1.WANStatus{
						{
							Name:          "isp-a",
							LinkUp:        false,
							Ipv4Reachable: true,
							Ipv6Reachable: true,
						},
					},
				}, nil
			},
		},
		{
			name:         "wan ipv4 unreachable",
			forwardingFn: upForwarding,
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				return &mwanv1.GetHealthResponse{
					WanInterfaces: []*mwanv1.WANStatus{
						{
							Name:          "isp-a",
							LinkUp:        true,
							Ipv4Reachable: false,
							Ipv6Reachable: true,
						},
					},
				}, nil
			},
		},
		{
			name:         "get health rpc error",
			forwardingFn: upForwarding,
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				return nil, errRPC
			},
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				client := &Client{
					rpc: &fakeDaemonClient{
						forwardingFn: tc.forwardingFn,
						healthFn:     tc.healthFn,
					},
					logger:     slog.New(slog.DiscardHandler),
					pollPeriod: time.Millisecond,
				}

				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
				defer cancel()

				err := client.WaitHealthy(ctx)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("WaitHealthy() = %v, want %v", err, context.DeadlineExceeded)
				}
			},
		)
	}
}
