package gateway

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"goodkind.io/mwan/fieldtest/internal/runner"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

type fakeDaemonClient struct {
	mwanv1.MwanDaemonClient

	forwardingFn func(context.Context, *mwanv1.GetForwardingStatusRequest) (
		*mwanv1.GetForwardingStatusResponse,
		error,
	)
	healthFn    func(context.Context, *mwanv1.GetHealthRequest) (*mwanv1.GetHealthResponse, error)
	bgpStatusFn func(context.Context, *mwanv1.GetBGPStatusRequest) (
		*mwanv1.GetBGPStatusResponse,
		error,
	)
	statusFn func(context.Context, *mwanv1.GetStatusRequest) (
		*mwanv1.GetStatusResponse,
		error,
	)
	cardMetricsFn func(context.Context, *mwanv1.GetCardMetricsRequest) (
		*mwanv1.GetCardMetricsResponse,
		error,
	)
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

func (f *fakeDaemonClient) GetBGPStatus(
	ctx context.Context,
	req *mwanv1.GetBGPStatusRequest,
	_ ...grpc.CallOption,
) (*mwanv1.GetBGPStatusResponse, error) {
	return f.bgpStatusFn(ctx, req)
}

func (f *fakeDaemonClient) GetStatus(
	ctx context.Context,
	req *mwanv1.GetStatusRequest,
	_ ...grpc.CallOption,
) (*mwanv1.GetStatusResponse, error) {
	return f.statusFn(ctx, req)
}

func (f *fakeDaemonClient) GetCardMetrics(
	ctx context.Context,
	req *mwanv1.GetCardMetricsRequest,
	_ ...grpc.CallOption,
) (*mwanv1.GetCardMetricsResponse, error) {
	return f.cardMetricsFn(ctx, req)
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

func TestBGPStatus(t *testing.T) {
	t.Parallel()

	client := &Client{
		rpc: &fakeDaemonClient{
			bgpStatusFn: func(
				context.Context,
				*mwanv1.GetBGPStatusRequest,
			) (*mwanv1.GetBGPStatusResponse, error) {
				return &mwanv1.GetBGPStatusResponse{
					Announcing:     true,
					AllEstablished: false,
					Peers: []*mwanv1.BGPPeerStatus{
						{
							Address:      "10.0.0.1",
							Afi:          "ipv4",
							SessionState: "ESTABLISHED",
							Established:  true,
						},
						{
							Address:      "fd00:10::1",
							Afi:          "ipv6",
							SessionState: "ACTIVE",
							Established:  false,
						},
					},
				}, nil
			},
		},
		logger: slog.New(slog.DiscardHandler),
	}

	got, err := client.BGPStatus(t.Context())
	if err != nil {
		t.Fatalf("BGPStatus() unexpected error: %v", err)
	}

	if !got.Announcing || got.AllEstablished {
		t.Fatalf(
			"BGPStatus flags = (announcing=%t allEstablished=%t), want (true, false)",
			got.Announcing,
			got.AllEstablished,
		)
	}

	if len(got.Peers) != 2 {
		t.Fatalf("len(Peers) = %d, want 2", len(got.Peers))
	}

	if got.Peers[0].Address != "10.0.0.1" || got.Peers[0].AFI != "ipv4" ||
		got.Peers[0].SessionState != "ESTABLISHED" || !got.Peers[0].Established {
		t.Fatalf("Peers[0] = %+v, want established 10.0.0.1 ipv4", got.Peers[0])
	}

	if got.Peers[1].Address != "fd00:10::1" || got.Peers[1].AFI != "ipv6" ||
		got.Peers[1].SessionState != "ACTIVE" || got.Peers[1].Established {
		t.Fatalf("Peers[1] = %+v, want active fd00:10::1 ipv6", got.Peers[1])
	}
}

func TestBGPStatusRPCError(t *testing.T) {
	t.Parallel()

	errRPC := errors.New("bgp rpc failed")
	client := &Client{
		rpc: &fakeDaemonClient{
			bgpStatusFn: func(
				context.Context,
				*mwanv1.GetBGPStatusRequest,
			) (*mwanv1.GetBGPStatusResponse, error) {
				return nil, errRPC
			},
		},
		logger: slog.New(slog.DiscardHandler),
	}

	if _, err := client.BGPStatus(t.Context()); !errors.Is(err, errRPC) {
		t.Fatalf("BGPStatus() error = %v, want %v", err, errRPC)
	}
}

func TestDaemonControlRequiresSSHConfig(t *testing.T) {
	t.Parallel()

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
	}

	if err := client.StopDaemon(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("StopDaemon() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.KillDaemon(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("KillDaemon() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.FreezeDaemon(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("FreezeDaemon() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.ThawDaemon(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("ThawDaemon() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.RestartOVS(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("RestartOVS() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.ReloadDaemon(t.Context(), nil); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("ReloadDaemon() error = %v, want %v", err, errSSHHostMissing)
	}

	if _, err := client.CheckNetwork(t.Context(), []byte("{}")); !errors.Is(
		err,
		errSSHHostMissing,
	) {
		t.Fatalf("CheckNetwork() error = %v, want %v", err, errSSHHostMissing)
	}
}

func TestProviderStatuses(t *testing.T) {
	t.Parallel()

	client := &Client{
		rpc: &fakeDaemonClient{
			statusFn: func(
				context.Context,
				*mwanv1.GetStatusRequest,
			) (*mwanv1.GetStatusResponse, error) {
				return &mwanv1.GetStatusResponse{
					Providers: []*mwanv1.ProviderStatus{
						{
							Name:          "isp-a",
							InterfaceName: "enp3s0f0s12",
							LinkUp:        true,
							Ipv4Healthy:   false,
							Ipv6Healthy:   false,
							Ipv4Eligible:  false,
							Ipv6Eligible:  false,
						},
						{
							Name:          "isp-b",
							InterfaceName: "enp3s0f0s13",
							LinkUp:        true,
							Ipv4Healthy:   true,
							Ipv6Healthy:   true,
							Ipv4Eligible:  true,
							Ipv6Eligible:  true,
						},
					},
				}, nil
			},
		},
		logger: slog.New(slog.DiscardHandler),
	}

	got, err := client.ProviderStatuses(t.Context())
	if err != nil {
		t.Fatalf("ProviderStatuses() unexpected error: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("len(ProviderStatuses) = %d, want 2", len(got))
	}

	if got[0].Name != "isp-a" || got[0].IPv4Healthy || got[0].IPv6Healthy {
		t.Fatalf("providers[0] = %+v, want unhealthy isp-a", got[0])
	}

	if got[1].Name != "isp-b" || !got[1].IPv4Healthy || !got[1].IPv6Healthy {
		t.Fatalf("providers[1] = %+v, want healthy isp-b", got[1])
	}
}

func TestCardMetricsQuietContextSuppressesErrorLog(t *testing.T) {
	t.Parallel()

	errRPC := errors.New("connection refused")

	var quietBuf bytes.Buffer
	quietClient := &Client{
		rpc: &fakeDaemonClient{
			cardMetricsFn: func(
				context.Context,
				*mwanv1.GetCardMetricsRequest,
			) (*mwanv1.GetCardMetricsResponse, error) {
				return nil, errRPC
			},
		},
		logger: slog.New(
			slog.NewTextHandler(&quietBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		),
	}

	if _, err := quietClient.CardMetrics(runner.WithQuietCardMetrics(t.Context())); !errors.Is(
		err,
		errRPC,
	) {
		t.Fatalf("quiet CardMetrics() error = %v, want %v", err, errRPC)
	}

	quietLogs := quietBuf.String()
	if strings.Contains(quietLogs, "level=ERROR") || !strings.Contains(quietLogs, "level=DEBUG") {
		t.Fatalf("quiet CardMetrics() logs = %q, want DEBUG without ERROR", quietLogs)
	}

	var requiredBuf bytes.Buffer
	requiredClient := &Client{
		rpc: &fakeDaemonClient{
			cardMetricsFn: func(
				context.Context,
				*mwanv1.GetCardMetricsRequest,
			) (*mwanv1.GetCardMetricsResponse, error) {
				return nil, errRPC
			},
		},
		logger: slog.New(
			slog.NewTextHandler(&requiredBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		),
	}

	if _, err := requiredClient.CardMetrics(t.Context()); !errors.Is(err, errRPC) {
		t.Fatalf("required CardMetrics() error = %v, want %v", err, errRPC)
	}

	if !strings.Contains(requiredBuf.String(), "level=ERROR") {
		t.Fatalf("required CardMetrics() logs = %q, want ERROR", requiredBuf.String())
	}
}
