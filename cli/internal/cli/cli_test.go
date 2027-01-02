package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"goodkind.io/mwan/cli/internal/cli"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const bufconnSize = 1024 * 1024

type fakeDaemonServer struct {
	mwanv1.UnimplementedMwanDaemonServer

	mu            sync.Mutex
	lastPingReq   *mwanv1.PingRequest
	rpcErr        error
	announceResp  *mwanv1.AnnounceRoutesResponse
	withdrawResp  *mwanv1.WithdrawRoutesResponse
	watchEvents   []*mwanv1.DaemonEvent
	watchHoldOpen bool
	watchErr      error
}

func (s *fakeDaemonServer) GetStatus(
	_ context.Context,
	_ *mwanv1.GetStatusRequest,
) (*mwanv1.GetStatusResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	return &mwanv1.GetStatusResponse{
		Role:      "primary",
		Dataplane: "ovs",
		Forwarding: &mwanv1.GetForwardingStatusResponse{
			Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
			Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_DOWN,
		},
		Providers: []*mwanv1.ProviderStatus{
			{
				Name:            "fiber",
				InterfaceName:   "eth1",
				Tier:            1,
				Weight:          100,
				LinkUp:          true,
				Ipv4Healthy:     true,
				Ipv6Healthy:     true,
				Ipv4Eligible:    true,
				Ipv6Eligible:    true,
				DelegatedPrefix: "2001:db8:1::/56",
			},
		},
		Bgp: &mwanv1.GetBGPStatusResponse{
			Announcing:     true,
			AllEstablished: true,
			AnnouncingIpv4: true,
			AnnouncingIpv6: true,
			Peers: []*mwanv1.BGPPeerStatus{
				{
					Address:      "192.0.2.1",
					Afi:          "ipv4",
					SessionState: "established",
					Established:  true,
					UpSinceEpoch: 1700000000,
				},
			},
		},
		Health: &mwanv1.GetHealthResponse{
			Ipv4Ok:            true,
			Ipv6Ok:            true,
			BgpAnnouncing:     true,
			BgpAllEstablished: true,
			FailedUnits:       []string{},
		},
	}, nil
}

func (s *fakeDaemonServer) GetForwardingStatus(
	_ context.Context,
	_ *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
		Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN,
	}, nil
}

func (s *fakeDaemonServer) GetOVSRules(
	_ context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	packets := uint64(42)
	offloaded := uint64(40)

	return &mwanv1.GetOVSRulesResponse{
		Configured: true,
		Bridge:     "br-mwan",
		Rules: []*mwanv1.OVSRule{
			{
				Name:             "steer-fiber",
				Definition:       "table=0,priority=100,ip",
				Forwarding:       "output:1",
				Packets:          &packets,
				OffloadedPackets: &offloaded,
			},
			{
				Name:       "fallback",
				Definition: "table=0,priority=1",
				Forwarding: "NORMAL",
			},
		},
	}, nil
}

func (s *fakeDaemonServer) GetBGPStatus(
	_ context.Context,
	_ *mwanv1.GetBGPStatusRequest,
) (*mwanv1.GetBGPStatusResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	return &mwanv1.GetBGPStatusResponse{
		Announcing:     true,
		AllEstablished: false,
		AnnouncingIpv4: true,
		AnnouncingIpv6: false,
		Peers: []*mwanv1.BGPPeerStatus{
			{
				Address:      "192.0.2.1",
				Afi:          "ipv4",
				SessionState: "established",
				Established:  true,
				UpSinceEpoch: 1700000100,
			},
			{
				Address:      "2001:db8::1",
				Afi:          "ipv6",
				SessionState: "active",
				Established:  false,
				UpSinceEpoch: 0,
			},
		},
	}, nil
}

func (s *fakeDaemonServer) AnnounceRoutes(
	_ context.Context,
	_ *mwanv1.AnnounceRoutesRequest,
) (*mwanv1.AnnounceRoutesResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	if s.announceResp != nil {
		return s.announceResp, nil
	}

	return &mwanv1.AnnounceRoutesResponse{Success: true}, nil
}

func (s *fakeDaemonServer) WithdrawRoutes(
	_ context.Context,
	_ *mwanv1.WithdrawRoutesRequest,
) (*mwanv1.WithdrawRoutesResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	if s.withdrawResp != nil {
		return s.withdrawResp, nil
	}

	return &mwanv1.WithdrawRoutesResponse{Success: true}, nil
}

func (s *fakeDaemonServer) Ping(
	_ context.Context,
	req *mwanv1.PingRequest,
) (*mwanv1.PingResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	s.lastPingReq = req

	return &mwanv1.PingResponse{
		Success:         true,
		PacketsReceived: req.GetCount(),
	}, nil
}

func (s *fakeDaemonServer) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream grpc.ServerStreamingServer[mwanv1.DaemonEvent],
) error {
	s.mu.Lock()
	rpcErr := s.rpcErr
	watchErr := s.watchErr
	events := append([]*mwanv1.DaemonEvent(nil), s.watchEvents...)
	holdOpen := s.watchHoldOpen
	s.mu.Unlock()

	if rpcErr != nil {
		return rpcErr
	}

	for _, event := range events {
		if err := stream.Send(event); err != nil {
			return err
		}
	}

	if watchErr != nil {
		return watchErr
	}

	if holdOpen {
		<-stream.Context().Done()

		return stream.Context().Err()
	}

	return nil
}

func (s *fakeDaemonServer) GetConfigState(
	_ context.Context,
	_ *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	return &mwanv1.GetConfigStateResponse{
		ConfigHash:      "abc123def456",
		LastChangeEpoch: 1700000200,
		ConfigManifest:  "abc123  /etc/mwan/network.json\n",
	}, nil
}

func (s *fakeDaemonServer) GetSystemInfo(
	_ context.Context,
	_ *mwanv1.GetSystemInfoRequest,
) (*mwanv1.GetSystemInfoResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	return &mwanv1.GetSystemInfoResponse{
		Hostname:         "gw-primary",
		UptimeSeconds:    86400,
		LoadAverage:      "0.12 0.10 0.08",
		MemoryUsedBytes:  1024,
		MemoryTotalBytes: 4096,
		DiskUsedBytes:    2048,
		DiskTotalBytes:   8192,
		Components: []*mwanv1.ComponentVersion{
			{
				Name:        "Open vSwitch package",
				Description: "Installed Open vSwitch package",
				Version:     "3.6.1000-1+mwan12",
			},
			{
				Name:        "NIC firmware",
				Description: "Active Mellanox NIC firmware",
				Version:     "24.51.2014",
			},
		},
	}, nil
}

type testHarness struct {
	server      *fakeDaemonServer
	lastTarget  string
	mu          sync.Mutex
	dialOptions []grpc.DialOption
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()

	listener := bufconn.Listen(bufconnSize)
	fake := &fakeDaemonServer{
		watchEvents: []*mwanv1.DaemonEvent{
			{
				TimestampEpoch: 1700000300,
				Event: &mwanv1.DaemonEvent_ConfigChanged{
					ConfigChanged: &mwanv1.ConfigChangedEvent{
						OldHash: "old111",
						NewHash: "new222",
					},
				},
			},
			{
				TimestampEpoch: 1700000305,
				Event: &mwanv1.DaemonEvent_HealthTransition{
					HealthTransition: &mwanv1.HealthTransitionEvent{
						InterfaceName: "eth1",
						OldState:      "down",
						NewState:      "up",
					},
				},
			},
		},
	}

	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(grpcServer, fake)

	go func() {
		_ = grpcServer.Serve(listener)
	}()

	t.Cleanup(func() {
		grpcServer.Stop()
		_ = listener.Close()
	})

	harness := &testHarness{server: fake}
	harness.dialOptions = []grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			harness.mu.Lock()
			harness.lastTarget = address
			harness.mu.Unlock()

			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}

	return harness
}

func (h *testHarness) run(
	ctx context.Context,
	args ...string,
) (string, string, error) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	opts := cli.Options{
		Stdout:      &stdout,
		Stderr:      &stderr,
		DialOptions: h.dialOptions,
	}

	err := cli.Execute(ctx, args, opts)

	return stdout.String(), stderr.String(), err
}

func TestSubcommandsTextAndJSON(t *testing.T) {
	harness := newTestHarness(t)

	cases := []struct {
		name         string
		args         []string
		wantTextSubs []string
		wantJSONKeys []string
	}{
		{
			name: "status",
			args: []string{"status"},
			wantTextSubs: []string{
				"Role: primary",
				"Dataplane: ovs",
				"Forwarding: ipv4=up ipv6=down",
				"fiber",
				"2001:db8:1::/56",
			},
			wantJSONKeys: []string{"role", "dataplane", "forwarding", "providers", "bgp", "health"},
		},
		{
			name:         "forwarding",
			args:         []string{"forwarding"},
			wantTextSubs: []string{"IPv4: up", "IPv6: unknown"},
			wantJSONKeys: []string{"ipv4", "ipv6"},
		},
		{
			name: "ovs-rules",
			args: []string{"ovs-rules"},
			wantTextSubs: []string{
				"Configured: true",
				"Bridge: br-mwan",
				"steer-fiber",
				"42",
				"40",
				"fallback",
				"-",
			},
			wantJSONKeys: []string{"configured", "bridge", "rules"},
		},
		{
			name: "bgp status",
			args: []string{"bgp", "status"},
			wantTextSubs: []string{
				"Announcing: true (ipv4=true ipv6=false)",
				"All Established: false",
				"192.0.2.1",
				"2001:db8::1",
			},
			wantJSONKeys: []string{"announcing", "allEstablished", "peers"},
		},
		{
			name:         "bgp announce",
			args:         []string{"bgp", "announce"},
			wantTextSubs: []string{"Action: announce", "Success: true"},
			wantJSONKeys: []string{"success", "error"},
		},
		{
			name:         "bgp withdraw",
			args:         []string{"bgp", "withdraw"},
			wantTextSubs: []string{"Action: withdraw", "Success: true"},
			wantJSONKeys: []string{"success", "error"},
		},
		{
			name: "ping",
			args: []string{
				"ping",
				"1.1.1.1",
				"--bind-interface",
				"eth1",
				"--count",
				"3",
				"--timeout-seconds",
				"2",
			},
			wantTextSubs: []string{
				"Target: 1.1.1.1",
				"Success: true",
				"Packets Received: 3",
			},
			wantJSONKeys: []string{"success", "packetsReceived"},
		},
		{
			name: "config-state",
			args: []string{"config-state"},
			wantTextSubs: []string{
				"Config Hash: abc123def456",
				"Last Change Epoch: 1700000200",
				"/etc/mwan/network.json",
			},
			wantJSONKeys: []string{"configHash", "lastChangeEpoch", "configManifest"},
		},
		{
			name: "system-info",
			args: []string{"system-info"},
			wantTextSubs: []string{
				"Hostname: gw-primary",
				"Uptime Seconds: 86400",
				"Load Average: 0.12 0.10 0.08",
				"Memory Bytes: 1024 / 4096",
				"Disk Bytes: 2048 / 8192",
			},
			wantJSONKeys: []string{
				"hostname",
				"uptimeSeconds",
				"loadAverage",
				"memoryUsedBytes",
				"diskTotalBytes",
			},
		},
		{
			name: "version",
			args: []string{"version"},
			wantTextSubs: []string{
				"Version:",
				"Commit:",
				"Dirty:",
				"Build Time:",
			},
			wantJSONKeys: []string{"version", "commit", "dirty", "build_time"},
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name+"/text",
			func(t *testing.T) {
				out, _, err := harness.run(context.Background(), tc.args...)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				for _, sub := range tc.wantTextSubs {
					if !strings.Contains(out, sub) {
						t.Errorf("text output missing %q:\n%s", sub, out)
					}
				}
			},
		)

		t.Run(
			tc.name+"/json",
			func(t *testing.T) {
				jsonArgs := append([]string{"--json"}, tc.args...)

				out, _, err := harness.run(context.Background(), jsonArgs...)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				var decoded map[string]any
				if err := json.Unmarshal([]byte(out), &decoded); err != nil {
					t.Fatalf("invalid JSON output: %v\n%s", err, out)
				}

				for _, key := range tc.wantJSONKeys {
					if _, ok := decoded[key]; !ok {
						t.Errorf("JSON output missing key %q:\n%s", key, out)
					}
				}
			},
		)
	}

	harness.server.mu.Lock()
	pingReq := harness.server.lastPingReq
	harness.server.mu.Unlock()

	if pingReq == nil {
		t.Fatal("expected PingRequest to be recorded")
	}

	if pingReq.GetTarget() != "1.1.1.1" ||
		pingReq.GetBindInterface() != "eth1" ||
		pingReq.GetCount() != 3 ||
		pingReq.GetTimeoutSeconds() != 2 {
		t.Errorf("unexpected PingRequest: %+v", pingReq)
	}
}

func TestWatchTextJSONAndCancellation(t *testing.T) {
	harness := newTestHarness(t)

	t.Run(
		"text",
		func(t *testing.T) {
			out, _, err := harness.run(context.Background(), "watch")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			wantSubs := []string{
				"1700000300 config_changed old_hash=old111 new_hash=new222",
				"1700000305 health_transition interface=eth1 old_state=down new_state=up",
			}
			for _, sub := range wantSubs {
				if !strings.Contains(out, sub) {
					t.Errorf("watch text output missing %q:\n%s", sub, out)
				}
			}
		},
	)

	t.Run(
		"json",
		func(t *testing.T) {
			out, _, err := harness.run(context.Background(), "--json", "watch")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) != 2 {
				t.Fatalf("expected 2 NDJSON lines, got %d:\n%s", len(lines), out)
			}

			for i, line := range lines {
				var decoded map[string]any
				if err := json.Unmarshal([]byte(line), &decoded); err != nil {
					t.Errorf("line %d is not valid JSON: %v (%q)", i, err, line)
				}
			}
		},
	)

	t.Run(
		"context cancellation",
		func(t *testing.T) {
			harness.server.mu.Lock()
			harness.server.watchHoldOpen = true
			harness.server.mu.Unlock()
			defer func() {
				harness.server.mu.Lock()
				harness.server.watchHoldOpen = false
				harness.server.mu.Unlock()
			}()

			ctx, cancel := context.WithCancel(context.Background())

			var stdout bytes.Buffer
			var stderr bytes.Buffer

			errCh := make(chan error, 1)
			go func() {
				errCh <- cli.Execute(
					ctx,
					[]string{"watch"},
					cli.Options{
						Stdout:      &stdout,
						Stderr:      &stderr,
						DialOptions: harness.dialOptions,
					},
				)
			}()

			cancel()

			if err := <-errCh; err != nil {
				t.Fatalf("expected clean exit on cancellation, got: %v", err)
			}
		},
	)
}

func TestTargetResolution(t *testing.T) {
	harness := newTestHarness(t)

	tests := []struct {
		name       string
		args       []string
		wantTarget string
	}{
		{
			name:       "default socket",
			args:       []string{"forwarding"},
			wantTarget: "unix:///run/mwan-daemon.sock",
		},
		{
			name:       "custom socket",
			args:       []string{"--socket", "/var/run/custom.sock", "forwarding"},
			wantTarget: "unix:///var/run/custom.sock",
		},
		{
			name: "addr overrides socket",
			args: []string{
				"--socket",
				"/var/run/custom.sock",
				"--addr",
				"127.0.0.1:9090",
				"forwarding",
			},
			wantTarget: "127.0.0.1:9090",
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				if _, _, err := harness.run(context.Background(), tc.args...); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				harness.mu.Lock()
				got := harness.lastTarget
				harness.mu.Unlock()

				if got != tc.wantTarget {
					t.Errorf("got target %q, want %q", got, tc.wantTarget)
				}
			},
		)
	}
}

func TestFlagValidationErrors(t *testing.T) {
	harness := newTestHarness(t)

	cases := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{
			name:    "removed output-format flag",
			args:    []string{"--output-format", "json", "status"},
			wantErr: nil,
		},
		{
			name:    "invalid output flag",
			args:    []string{"--output", "yaml", "status"},
			wantErr: cli.ErrInvalidOutputFormat,
		},
		{
			name:    "conflicting json and output csv",
			args:    []string{"--json", "--output", "csv", "status"},
			wantErr: cli.ErrConflictingOutputFlags,
		},
		{
			name:    "conflicting json and output text",
			args:    []string{"--json", "--output", "text", "status"},
			wantErr: cli.ErrConflictingOutputFlags,
		},
		{
			name:    "conflicting json and output tsv",
			args:    []string{"--json", "--output", "tsv", "status"},
			wantErr: cli.ErrConflictingOutputFlags,
		},
		{
			name:    "unsupported csv on watch",
			args:    []string{"--output", "csv", "watch"},
			wantErr: cli.ErrUnsupportedOutputFormat,
		},
		{
			name:    "unsupported tsv on watch",
			args:    []string{"--output", "tsv", "watch"},
			wantErr: cli.ErrUnsupportedOutputFormat,
		},
		{
			name:    "unsupported csv on bgp announce",
			args:    []string{"--output", "csv", "bgp", "announce"},
			wantErr: cli.ErrUnsupportedOutputFormat,
		},
		{
			name:    "unsupported tsv on bgp withdraw",
			args:    []string{"--output", "tsv", "bgp", "withdraw"},
			wantErr: cli.ErrUnsupportedOutputFormat,
		},
		{
			name:    "zero timeout",
			args:    []string{"--timeout", "0s", "status"},
			wantErr: cli.ErrInvalidTimeout,
		},
		{
			name:    "negative timeout",
			args:    []string{"--timeout", "-5s", "status"},
			wantErr: cli.ErrInvalidTimeout,
		},
		{
			name:    "empty socket without addr",
			args:    []string{"--socket", "   ", "status"},
			wantErr: cli.ErrEmptySocketPath,
		},
		{
			name:    "missing ping target",
			args:    []string{"ping"},
			wantErr: nil,
		},
		{
			name:    "blank ping target",
			args:    []string{"ping", "   "},
			wantErr: cli.ErrEmptyPingTarget,
		},
		{
			name:    "negative ping count",
			args:    []string{"ping", "1.1.1.1", "--count", "-1"},
			wantErr: cli.ErrInvalidPingCount,
		},
		{
			name:    "negative ping timeout",
			args:    []string{"ping", "1.1.1.1", "--timeout-seconds", "-2"},
			wantErr: cli.ErrInvalidPingTimeout,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				_, _, err := harness.run(context.Background(), tc.args...)
				if err == nil {
					t.Fatalf("expected error for args %v, got nil", tc.args)
				}

				if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
					t.Errorf("got error %v, want %v", err, tc.wantErr)
				}
			},
		)
	}
}

func TestRPCErrorPropagation(t *testing.T) {
	harness := newTestHarness(t)

	t.Run(
		"unary RPC failure",
		func(t *testing.T) {
			harness.server.mu.Lock()
			harness.server.rpcErr = status.Error(codes.Unavailable, "daemon offline")
			harness.server.mu.Unlock()
			defer func() {
				harness.server.mu.Lock()
				harness.server.rpcErr = nil
				harness.server.mu.Unlock()
			}()

			_, _, err := harness.run(context.Background(), "status")
			if err == nil {
				t.Fatal("expected error from unavailable daemon, got nil")
			}

			if !strings.Contains(err.Error(), "daemon offline") {
				t.Errorf("expected error to contain RPC message, got: %v", err)
			}
		},
	)

	t.Run(
		"stream RPC failure",
		func(t *testing.T) {
			harness.server.mu.Lock()
			harness.server.watchErr = status.Error(codes.Internal, "stream broke")
			harness.server.mu.Unlock()
			defer func() {
				harness.server.mu.Lock()
				harness.server.watchErr = nil
				harness.server.mu.Unlock()
			}()

			_, _, err := harness.run(context.Background(), "watch")
			if err == nil {
				t.Fatal("expected error from failing watch stream, got nil")
			}

			if !strings.Contains(err.Error(), "stream broke") {
				t.Errorf("expected error to contain stream message, got: %v", err)
			}
		},
	)

	t.Run(
		"bgp announce failure response",
		func(t *testing.T) {
			harness.server.mu.Lock()
			harness.server.announceResp = &mwanv1.AnnounceRoutesResponse{
				Success: false,
				Error:   "bgp session down",
			}
			harness.server.mu.Unlock()
			defer func() {
				harness.server.mu.Lock()
				harness.server.announceResp = nil
				harness.server.mu.Unlock()
			}()

			out, _, err := harness.run(context.Background(), "bgp", "announce")
			if !errors.Is(err, cli.ErrRemoteOperationFailed) {
				t.Fatalf("got error %v, want %v", err, cli.ErrRemoteOperationFailed)
			}

			if !strings.Contains(out, "bgp session down") {
				t.Errorf("expected output to contain daemon error, got:\n%s", out)
			}
		},
	)

	t.Run(
		"bgp withdraw failure response",
		func(t *testing.T) {
			harness.server.mu.Lock()
			harness.server.withdrawResp = &mwanv1.WithdrawRoutesResponse{
				Success: false,
				Error:   "already withdrawn",
			}
			harness.server.mu.Unlock()
			defer func() {
				harness.server.mu.Lock()
				harness.server.withdrawResp = nil
				harness.server.mu.Unlock()
			}()

			out, _, err := harness.run(context.Background(), "bgp", "withdraw")
			if !errors.Is(err, cli.ErrRemoteOperationFailed) {
				t.Fatalf("got error %v, want %v", err, cli.ErrRemoteOperationFailed)
			}

			if !strings.Contains(out, "already withdrawn") {
				t.Errorf("expected output to contain daemon error, got:\n%s", out)
			}
		},
	)
}
