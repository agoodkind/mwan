package gateway

import (
	"context"
	"errors"
	"log/slog"
	"slices"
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

func TestExtractWANInterfaces(t *testing.T) {
	t.Parallel()

	networkJSON := []byte(
		`{
		"ietf-interfaces:interfaces": {
			"interface": [
				{
					"name": "oob_net0",
					"type": "iana-if-type:other"
				},
				{
					"name": "enp3s0f1s0",
					"type": "iana-if-type:other",
					"goodkind-mwan-steering:connection-id": "enp3s0f1s0"
				},
				{
					"name": "enp3s0f0s14",
					"goodkind-mwan-steering:wan": null
				},
				{
					"name": "enp3s0f0s12",
					"goodkind-mwan-steering:wan": {
						"name": "isp-a"
					}
				},
				{
					"name": "enp3s0f0s13",
					"goodkind-mwan-steering:wan": {
						"name": "isp-b"
					}
				}
			]
		}
	}`,
	)

	got, err := extractWANInterfaces(networkJSON)
	if err != nil {
		t.Fatalf("extractWANInterfaces() unexpected error: %v", err)
	}

	want := []string{"enp3s0f0s12", "enp3s0f0s13"}
	if !slices.Equal(got, want) {
		t.Fatalf("extractWANInterfaces() = %v, want %v", got, want)
	}

	if _, err := extractWANInterfaces([]byte("{invalid")); err == nil {
		t.Fatal("extractWANInterfaces() expected error for invalid JSON, got nil")
	}
}

func TestWaitHealthyIgnoresUnmanagedInterfaces(t *testing.T) {
	t.Parallel()

	client := &Client{
		rpc: &fakeDaemonClient{
			forwardingFn: upForwarding,
			healthFn: func(
				context.Context,
				*mwanv1.GetHealthRequest,
			) (*mwanv1.GetHealthResponse, error) {
				return &mwanv1.GetHealthResponse{
					WanInterfaces: []*mwanv1.WANStatus{
						{
							Name:          "oob_net0",
							LinkUp:        false,
							Ipv4Reachable: false,
							Ipv6Reachable: false,
						},
						{
							Name:          "enp3s0f1s0",
							LinkUp:        true,
							Ipv4Reachable: false,
							Ipv6Reachable: false,
						},
						{
							Name:          "enp3s0f0s12",
							LinkUp:        true,
							Ipv4Reachable: true,
							Ipv6Reachable: true,
						},
						{
							Name:          "enp3s0f0s13",
							LinkUp:        true,
							Ipv4Reachable: true,
							Ipv6Reachable: true,
						},
					},
				}, nil
			},
		},
		logger:       slog.New(slog.DiscardHandler),
		pollPeriod:   time.Millisecond,
		expectedWANs: []string{"enp3s0f0s12", "enp3s0f0s13"},
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	if err := client.WaitHealthy(ctx); err != nil {
		t.Fatalf("WaitHealthy() unexpected error: %v", err)
	}
}

func TestWaitHealthyWaitsForExpectedWANs(t *testing.T) {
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
				switch call {
				case 1:
					return &mwanv1.GetHealthResponse{
						WanInterfaces: []*mwanv1.WANStatus{
							{
								Name:          "oob_net0",
								LinkUp:        false,
								Ipv4Reachable: false,
								Ipv6Reachable: false,
							},
							{
								Name:          "enp3s0f0s12",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: true,
							},
						},
					}, nil
				case 2:
					return &mwanv1.GetHealthResponse{
						WanInterfaces: []*mwanv1.WANStatus{
							{
								Name:          "oob_net0",
								LinkUp:        false,
								Ipv4Reachable: false,
								Ipv6Reachable: false,
							},
							{
								Name:          "enp3s0f0s12",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: true,
							},
							{
								Name:          "enp3s0f0s13",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: false,
							},
						},
					}, nil
				default:
					return &mwanv1.GetHealthResponse{
						WanInterfaces: []*mwanv1.WANStatus{
							{
								Name:          "oob_net0",
								LinkUp:        false,
								Ipv4Reachable: false,
								Ipv6Reachable: false,
							},
							{
								Name:          "enp3s0f0s12",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: true,
							},
							{
								Name:          "enp3s0f0s13",
								LinkUp:        true,
								Ipv4Reachable: true,
								Ipv6Reachable: true,
							},
						},
					}, nil
				}
			},
		},
		logger:       slog.New(slog.DiscardHandler),
		pollPeriod:   time.Millisecond,
		expectedWANs: []string{"enp3s0f0s12", "enp3s0f0s13"},
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	if err := client.WaitHealthy(ctx); err != nil {
		t.Fatalf("WaitHealthy() unexpected error: %v", err)
	}

	if got := healthCalls.Load(); got != 3 {
		t.Fatalf("GetHealth calls = %d, want 3", got)
	}
}
