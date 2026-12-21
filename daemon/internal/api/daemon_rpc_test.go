package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/configstate"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/internal/wanstate"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const bufSize = 1024 * 1024

func startTestServer(t *testing.T, srv *Server) mwanv1.MwanDaemonClient {
	t.Helper()
	lis := bufconn.Listen(bufSize)
	s := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(s, srv)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(func() { s.Stop() })
	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	return mwanv1.NewMwanDaemonClient(conn)
}

func testLogger(t *testing.T) *slog.Logger {
	t.Helper()

	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestServerServesOnTCP(t *testing.T) {
	t.Parallel()
	lis, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}

	addr := lis.Addr().String()

	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(
		grpcServer,
		NewServer(testLogger(t), Dependencies{}),
	)

	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(func() { grpcServer.GracefulStop() })

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	cli := mwanv1.NewMwanDaemonClient(conn)
	_, err = cli.GetHealth(context.Background(), &mwanv1.GetHealthRequest{})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGetHealthFromLiveStateAndBGP(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{
		"att": {
			Verdict:   wanstate.HealthHealthy,
			V4Verdict: wanstate.HealthHealthy,
			V6Verdict: wanstate.HealthUnhealthy,
		},
		"webpass": {
			Verdict:   wanstate.HealthHealthy,
			V4Verdict: wanstate.HealthUnhealthy,
			V6Verdict: wanstate.HealthHealthy,
		},
	})
	store.SetRouting(
		0,
		map[string]wanstate.MemberRouting{
			"att":     {V4Ready: true, V6Ready: false},
			"webpass": {V4Ready: false, V6Ready: true},
		},
	)

	controller := &fakeBGPController{
		announcingV4: true,
		announcingV6: true,
		established:  true,
	}

	srv := NewServer(
		testLogger(t),
		Dependencies{
			BGP:       controller,
			LiveState: store,
			ForwardingStatus: func() forwarding.FamilyStatus {
				return forwarding.FamilyStatus{
					IPv4: forwarding.StatusUp,
					IPv6: forwarding.StatusDown,
				}
			},
		},
	)
	cli := startTestServer(t, srv)

	res, err := cli.GetHealth(context.Background(), &mwanv1.GetHealthRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if !res.GetIpv4Ok() || res.GetIpv6Ok() {
		t.Fatalf("ipv4_ok=%v ipv6_ok=%v want true,false", res.GetIpv4Ok(), res.GetIpv6Ok())
	}

	if !res.GetBgpAnnouncing() || !res.GetBgpAllEstablished() {
		t.Fatalf(
			"bgp announcing=%v established=%v want true,true",
			res.GetBgpAnnouncing(),
			res.GetBgpAllEstablished(),
		)
	}

	if len(res.GetWanInterfaces()) != 2 {
		t.Fatalf("wan_interfaces=%v want 2 entries", res.GetWanInterfaces())
	}

	att := res.GetWanInterfaces()[0]
	if att.GetName() != "att" || !att.GetLinkUp() || !att.GetIpv4Reachable() ||
		att.GetIpv6Reachable() {
		t.Fatalf("att status=%+v", att)
	}

	webpass := res.GetWanInterfaces()[1]
	if webpass.GetName() != "webpass" || !webpass.GetLinkUp() || webpass.GetIpv4Reachable() ||
		!webpass.GetIpv6Reachable() {
		t.Fatalf("webpass status=%+v", webpass)
	}
}

func TestGetHealthFallsBackToLiveStateWhenForwardingUnknown(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{
		"att": {
			Verdict:   wanstate.HealthHealthy,
			V4Verdict: wanstate.HealthHealthy,
			V6Verdict: wanstate.HealthUnhealthy,
		},
	})

	srv := NewServer(testLogger(t), Dependencies{LiveState: store})
	cli := startTestServer(t, srv)

	res, err := cli.GetHealth(context.Background(), &mwanv1.GetHealthRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if !res.GetIpv4Ok() || res.GetIpv6Ok() {
		t.Fatalf("ipv4_ok=%v ipv6_ok=%v want true,false", res.GetIpv4Ok(), res.GetIpv6Ok())
	}
}

func TestGetForwardingStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)

	res, err := cli.GetForwardingStatus(ctx, &mwanv1.GetForwardingStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if res.GetIpv4() != mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN ||
		res.GetIpv6() != mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN {
		t.Fatalf("initial forwarding status=%+v want UNKNOWN/UNKNOWN", res)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusDown,
		},
	)
	res, err = cli.GetForwardingStatus(ctx, &mwanv1.GetForwardingStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if res.GetIpv4() != mwanv1.ForwardingState_FORWARDING_STATE_UP ||
		res.GetIpv6() != mwanv1.ForwardingState_FORWARDING_STATE_DOWN {
		t.Fatalf("updated forwarding status=%+v want UP/DOWN", res)
	}
}

func TestGetStatusCombinesSubsystems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{
		"webpass": {
			Verdict:   wanstate.HealthHealthy,
			V4Verdict: wanstate.HealthHealthy,
			V6Verdict: wanstate.HealthHealthy,
		},
		"att": {
			Verdict:   wanstate.HealthUnhealthy,
			V4Verdict: wanstate.HealthUnhealthy,
			V6Verdict: wanstate.HealthUnhealthy,
		},
	})
	store.SetRouting(
		0,
		map[string]wanstate.MemberRouting{
			"webpass": {V4Ready: true, V6Ready: true},
			"att":     {V4Ready: false, V6Ready: false},
		},
	)
	store.SetTranslation(map[string]wanstate.MemberTranslation{
		"webpass": {
			V6: wanstate.FamilyTranslation{
				Mode:           "nptv6",
				Ready:          true,
				ExternalPrefix: netip.MustParsePrefix("2001:db8:beef:200::/60"),
			},
		},
	})

	controller := &fakeBGPController{
		announcingV4: true,
		announcingV6: true,
		established:  true,
		peers: []ibgp.PeerState{
			{
				Address:     "192.0.2.1",
				AFI:         "ipv4",
				State:       "ESTABLISHED",
				Established: true,
				UpSince:     1700000000,
			},
		},
	}

	srv := NewServer(
		testLogger(t),
		Dependencies{
			BGP:       controller,
			LiveState: store,
			Role:      "primary",
			Dataplane: "ovs",
			ForwardingStatus: func() forwarding.FamilyStatus {
				return forwarding.FamilyStatus{IPv4: forwarding.StatusUp, IPv6: forwarding.StatusUp}
			},
		},
	)
	cli := startTestServer(t, srv)

	res, err := cli.GetStatus(ctx, &mwanv1.GetStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if res.GetRole() != "primary" || res.GetDataplane() != "ovs" {
		t.Fatalf("role=%q dataplane=%q", res.GetRole(), res.GetDataplane())
	}

	if res.GetForwarding().GetIpv4() != mwanv1.ForwardingState_FORWARDING_STATE_UP ||
		res.GetForwarding().GetIpv6() != mwanv1.ForwardingState_FORWARDING_STATE_UP {
		t.Fatalf("forwarding=%+v", res.GetForwarding())
	}

	if len(res.GetProviders()) != 2 {
		t.Fatalf("providers=%+v want 2", res.GetProviders())
	}

	if res.GetProviders()[0].GetName() != "att" || res.GetProviders()[1].GetName() != "webpass" {
		t.Fatalf("providers not sorted: %+v", res.GetProviders())
	}

	wp := res.GetProviders()[1]
	if !wp.GetIpv4Healthy() || !wp.GetIpv6Healthy() || !wp.GetIpv4Eligible() ||
		!wp.GetIpv6Eligible() ||
		wp.GetDelegatedPrefix() != "2001:db8:beef:200::/60" {
		t.Fatalf("webpass provider=%+v", wp)
	}

	if res.GetBgp() == nil || !res.GetBgp().GetAnnouncing() || len(res.GetBgp().GetPeers()) != 1 {
		t.Fatalf("bgp=%+v", res.GetBgp())
	}

	if res.GetHealth() == nil || !res.GetHealth().GetIpv4Ok() || !res.GetHealth().GetIpv6Ok() {
		t.Fatalf("health=%+v", res.GetHealth())
	}
}

func TestGetOVSRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run(
		"nil callback returns unconfigured",
		func(t *testing.T) {
			t.Parallel()
			cli := startTestServer(t, NewServer(testLogger(t), Dependencies{}))
			res, err := cli.GetOVSRules(ctx, &mwanv1.GetOVSRulesRequest{})
			if err != nil {
				t.Fatal(err)
			}

			if res.GetConfigured() {
				t.Fatalf("configured=%v want false", res.GetConfigured())
			}
		},
	)

	t.Run(
		"configured preserves optional counters",
		func(t *testing.T) {
			t.Parallel()
			packets := uint64(42)
			offloaded := uint64(40)
			cli := startTestServer(
				t,
				NewServer(
					testLogger(t),
					Dependencies{
						OVSRules: func(context.Context) (bool, string, []ovsreport.Rule, error) {
							return true, "br0", []ovsreport.Rule{
								{
									Name:       "wan-att",
									Definition: "cookie=0x1, actions=output:1",
									Forwarding: "mixed",
									Packets:    &packets,
									Offloaded:  &offloaded,
								},
								{
									Name:       "wan-down",
									Definition: "",
									Forwarding: "unavailable",
									Packets:    nil,
									Offloaded:  nil,
								},
							}, nil
						},
					},
				),
			)
			res, err := cli.GetOVSRules(ctx, &mwanv1.GetOVSRulesRequest{})
			if err != nil {
				t.Fatal(err)
			}

			if !res.GetConfigured() || res.GetBridge() != "br0" || len(res.GetRules()) != 2 {
				t.Fatalf("response=%+v", res)
			}

			r0 := res.GetRules()[0]
			if r0.Packets == nil || *r0.Packets != 42 || r0.OffloadedPackets == nil ||
				*r0.OffloadedPackets != 40 {
				t.Fatalf("rule 0=%+v", r0)
			}

			r1 := res.GetRules()[1]
			if r1.Packets != nil || r1.OffloadedPackets != nil {
				t.Fatalf("rule 1=%+v want nil counters", r1)
			}
		},
	)

	t.Run(
		"callback error returns Internal",
		func(t *testing.T) {
			t.Parallel()
			cli := startTestServer(
				t,
				NewServer(
					testLogger(t),
					Dependencies{
						OVSRules: func(context.Context) (bool, string, []ovsreport.Rule, error) {
							return false, "", nil, errors.New("socket unavailable")
						},
					},
				),
			)
			_, err := cli.GetOVSRules(ctx, &mwanv1.GetOVSRulesRequest{})
			if status.Code(err) != codes.Internal {
				t.Fatalf("err=%v want Internal", err)
			}
		},
	)
}

func writeFakePingScript(t *testing.T, exitCode int, stdout string) string {
	t.Helper()
	tmp := t.TempDir()

	for _, name := range []string{"ping", "ping6"} {
		p := filepath.Join(tmp, name)
		script := fmt.Sprintf("#!/bin/sh\necho '%s'\nexit %d\n", stdout, exitCode)
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	return tmp
}

func TestPing_IPv4UsesPingBinary(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "ping.out")
	pingPath := filepath.Join(tmp, "ping")
	script := fmt.Sprintf(
		"#!/bin/sh\necho \"$@\" >> %q\necho '2 packets transmitted, 2 received'\nexit 0\n",
		out,
	)
	if err := os.WriteFile(pingPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	p6 := filepath.Join(tmp, "ping6")
	if err := os.WriteFile(p6, []byte("#!/bin/sh\nexit 99\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	_, err := cli.Ping(
		context.Background(),
		&mwanv1.PingRequest{
			Target: "8.8.8.8",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	args := string(b)
	if !strings.Contains(args, "8.8.8.8") {
		t.Fatalf("want target in args: %q", args)
	}

	if strings.Contains(args, "2606:") {
		t.Fatalf("unexpected ipv6 in ping args: %q", args)
	}
}

func TestPing_IPv6UsesPing6Binary(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "ping6.out")
	p6 := filepath.Join(tmp, "ping6")
	script := fmt.Sprintf(
		"#!/bin/sh\necho \"$@\" >> %q\necho '2 packets transmitted, 2 received'\nexit 0\n",
		out,
	)
	if err := os.WriteFile(p6, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	pingPath := filepath.Join(tmp, "ping")
	if err := os.WriteFile(pingPath, []byte("#!/bin/sh\nexit 99\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	_, err := cli.Ping(
		context.Background(),
		&mwanv1.PingRequest{
			Target: "2606:4700:4700::1111",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(b), "2606:4700:4700::1111") {
		t.Fatalf("args=%q", string(b))
	}
}

func TestPing_BindInterfaceAddsIFlag(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "args.log")
	pingPath := filepath.Join(tmp, "ping")
	script := fmt.Sprintf(
		"#!/bin/sh\necho \"$@\" >> %q\necho '2 packets transmitted, 2 received'\nexit 0\n",
		out,
	)
	if err := os.WriteFile(pingPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	p6 := filepath.Join(tmp, "ping6")
	if err := os.WriteFile(p6, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	_, err := cli.Ping(
		context.Background(),
		&mwanv1.PingRequest{
			Target:         "1.1.1.1",
			BindInterface:  "eth0",
			Count:          2,
			TimeoutSeconds: 3,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	b, _ := os.ReadFile(out)
	s := string(b)
	if !strings.Contains(s, "-I") || !strings.Contains(s, "eth0") {
		t.Fatalf("want -I eth0 in args, got %q", s)
	}
}

func TestPing_CountAndTimeoutDefaults(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "args.log")
	pingPath := filepath.Join(tmp, "ping")
	script := fmt.Sprintf(
		"#!/bin/sh\necho \"$@\" >> %q\necho '2 packets transmitted, 2 received'\nexit 0\n",
		out,
	)
	if err := os.WriteFile(pingPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	p6 := filepath.Join(tmp, "ping6")
	if err := os.WriteFile(p6, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	_, err := cli.Ping(
		context.Background(),
		&mwanv1.PingRequest{
			Target: "9.9.9.9",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	b, _ := os.ReadFile(out)
	s := string(b)
	if !strings.Contains(s, "-c 2") || !strings.Contains(s, "-W 3") {
		t.Fatalf("want -c 2 and -W 3, got %q", s)
	}
}

func TestPing_FailsExitOne(t *testing.T) {
	dir := writeFakePingScript(t, 1, "2 packets transmitted, 0 received")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	res, err := cli.Ping(context.Background(), &mwanv1.PingRequest{Target: "8.8.8.8"})
	if err != nil {
		t.Fatal(err)
	}

	if res.GetSuccess() {
		t.Fatal("want success false")
	}

	if res.GetPacketsReceived() != 0 {
		t.Fatalf("packets_received=%d want 0", res.GetPacketsReceived())
	}
}

func TestPing_PacketsReceivedParsed(t *testing.T) {
	dir := writeFakePingScript(t, 0, "2 packets transmitted, 7 received")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	res, err := cli.Ping(context.Background(), &mwanv1.PingRequest{Target: "8.8.8.8"})
	if err != nil {
		t.Fatal(err)
	}

	if !res.GetSuccess() || res.GetPacketsReceived() != 7 {
		t.Fatalf("success=%v packets=%d", res.GetSuccess(), res.GetPacketsReceived())
	}
}

func TestPing_EmptyTarget(t *testing.T) {
	t.Parallel()
	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	_, err := cli.Ping(context.Background(), &mwanv1.PingRequest{Target: "  "})
	if err == nil {
		t.Fatal("expected error")
	}

	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%v want InvalidArgument", status.Code(err))
	}
}

func TestPing_MissingBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	_, err := cli.Ping(context.Background(), &mwanv1.PingRequest{Target: "8.8.8.8"})
	if err == nil {
		t.Fatal("expected error")
	}

	if status.Code(err) != codes.Internal {
		t.Fatalf("code=%v want Internal", status.Code(err))
	}
}

func TestGetConfigStateReadsConfiguredRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "etc/mwan/network.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(testLogger(t), Dependencies{ConfigPath: root})
	cli := startTestServer(t, srv)
	before := time.Now().Unix()
	res, err := cli.GetConfigState(context.Background(), &mwanv1.GetConfigStateRequest{})
	if err != nil {
		t.Fatal(err)
	}

	expected := configstate.Read(root)
	if res.GetConfigHash() != expected.ConfigHash ||
		res.GetConfigManifest() != expected.ConfigManifest {
		t.Fatalf("configuration state differs: response=%v expected=%+v", res, expected)
	}

	after := time.Now().Unix()
	if res.GetLastChangeEpoch() < before || res.GetLastChangeEpoch() > after {
		t.Fatalf(
			"last_change_epoch=%d outside observation interval [%d, %d]",
			res.GetLastChangeEpoch(),
			before,
			after,
		)
	}
}

type fakeWatchStream struct {
	ctx context.Context
}

func (f *fakeWatchStream) Send(*mwanv1.DaemonEvent) error { return nil }

func (f *fakeWatchStream) SetHeader(metadata.MD) error { return nil }

func (f *fakeWatchStream) SendHeader(metadata.MD) error { return nil }

func (f *fakeWatchStream) SetTrailer(metadata.MD) {}

func (f *fakeWatchStream) Context() context.Context { return f.ctx }

func (f *fakeWatchStream) SendMsg(m any) error { return nil }

func (f *fakeWatchStream) RecvMsg(m any) error { return nil }

func TestWatchEvents_DirectHandlerReturnsContextErr(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv := NewServer(testLogger(t), Dependencies{})
	err := srv.WatchEvents(&mwanv1.WatchEventsRequest{}, &fakeWatchStream{ctx: ctx})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v want Canceled", err)
	}
}

func TestWatchEvents_ContextCancelled(t *testing.T) {
	t.Parallel()
	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := cli.WatchEvents(ctx, &mwanv1.WatchEventsRequest{})
	if err != nil {
		t.Fatal(err)
	}

	cancel()
	_, err = stream.Recv()
	if err == nil {
		t.Fatal("expected error after cancel")
	}
}

func TestParsePingReceivedCount(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want int32
	}{
		{"", 0},
		{"no match here", 0},
		{"3 packets transmitted, 5 received", 5},
		{"bad transmitted, notreceived", 0},
	}
	for _, tc := range tests {
		t.Run(
			tc.in,
			func(t *testing.T) {
				t.Parallel()
				if got := parsePingReceivedCount(tc.in); got != tc.want {
					t.Fatalf("parsePingReceivedCount(%q)=%d want %d", tc.in, got, tc.want)
				}
			},
		)
	}
}

func TestParseMeminfoLineKB(t *testing.T) {
	t.Parallel()
	t.Run(
		"ok",
		func(t *testing.T) {
			t.Parallel()
			v, ok := parseMeminfoLineKB("MemTotal:       12345 kB")
			if !ok || v != 12345 {
				t.Fatalf("got %v %v", v, ok)
			}
		},
	)
	t.Run(
		"no_colon",
		func(t *testing.T) {
			t.Parallel()
			_, ok := parseMeminfoLineKB("MemTotal 123")
			if ok {
				t.Fatal("expected false")
			}
		},
	)
	t.Run(
		"empty_fields",
		func(t *testing.T) {
			t.Parallel()
			_, ok := parseMeminfoLineKB("MemTotal:")
			if ok {
				t.Fatal("expected false")
			}
		},
	)
	t.Run(
		"bad_number",
		func(t *testing.T) {
			t.Parallel()
			_, ok := parseMeminfoLineKB("MemTotal:       xyz kB")
			if ok {
				t.Fatal("expected false")
			}
		},
	)
}

func TestReadUptimeSecondsFrom(t *testing.T) {
	t.Parallel()
	t.Run(
		"ok",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "uptime")
			if err := os.WriteFile(p, []byte("3661.12 7200.00\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			v, err := readUptimeSecondsFrom(p)
			if err != nil || v != 3661 {
				t.Fatalf("got %d %v", v, err)
			}
		},
	)
	t.Run(
		"missing",
		func(t *testing.T) {
			t.Parallel()
			_, err := readUptimeSecondsFrom(filepath.Join(t.TempDir(), "nope"))
			if err == nil {
				t.Fatal("expected error")
			}
		},
	)
	t.Run(
		"empty",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "uptime")
			if err := os.WriteFile(p, []byte(""), 0o644); err != nil {
				t.Fatal(err)
			}

			_, err := readUptimeSecondsFrom(p)
			if err == nil {
				t.Fatal("expected error for empty file")
			}
		},
	)
	t.Run(
		"bad_float",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "uptime")
			if err := os.WriteFile(p, []byte("notafloat idle\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			_, err := readUptimeSecondsFrom(p)
			if err == nil {
				t.Fatal("expected error for non-float")
			}
		},
	)
}

func TestReadLoadAverageFrom(t *testing.T) {
	t.Parallel()
	t.Run(
		"ok",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "loadavg")
			if err := os.WriteFile(p, []byte("0.12 0.08 0.05 1/200 12345\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			v, err := readLoadAverageFrom(p)
			if err != nil || v != "0.12 0.08 0.05" {
				t.Fatalf("got %q %v", v, err)
			}
		},
	)
	t.Run(
		"missing",
		func(t *testing.T) {
			t.Parallel()
			_, err := readLoadAverageFrom(filepath.Join(t.TempDir(), "nope"))
			if err == nil {
				t.Fatal("expected error")
			}
		},
	)
	t.Run(
		"too_few_fields",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "loadavg")
			if err := os.WriteFile(p, []byte("0.12 0.08\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			_, err := readLoadAverageFrom(p)
			if err == nil {
				t.Fatal("expected error for too few fields")
			}
		},
	)
}

func TestReadMeminfoKBFrom(t *testing.T) {
	t.Parallel()
	t.Run(
		"ok",
		func(t *testing.T) {
			t.Parallel()
			content := "MemTotal:       16384000 kB\nMemAvailable:   8192000 kB\nOther: 1 kB\n"
			p := filepath.Join(t.TempDir(), "meminfo")
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}

			tot, avail, err := readMeminfoKBFrom(p)
			if err != nil || tot != 16384000 || avail != 8192000 {
				t.Fatalf("tot=%d avail=%d err=%v", tot, avail, err)
			}
		},
	)
	t.Run(
		"missing_file",
		func(t *testing.T) {
			t.Parallel()
			_, _, err := readMeminfoKBFrom(filepath.Join(t.TempDir(), "nope"))
			if err == nil {
				t.Fatal("expected error")
			}
		},
	)
	t.Run(
		"missing_memtotal",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "meminfo")
			if err := os.WriteFile(p, []byte("MemAvailable: 1000 kB\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			_, _, err := readMeminfoKBFrom(p)
			if err == nil {
				t.Fatal("expected error")
			}
		},
	)
	t.Run(
		"missing_memavailable",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "meminfo")
			if err := os.WriteFile(p, []byte("MemTotal: 1000 kB\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			_, _, err := readMeminfoKBFrom(p)
			if err == nil {
				t.Fatal("expected error")
			}
		},
	)
	t.Run(
		"bad_memtotal_value",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "meminfo")
			if err := os.WriteFile(
				p,
				[]byte("MemTotal: bad kB\nMemAvailable: 1000 kB\n"),
				0o644,
			); err != nil {
				t.Fatal(err)
			}

			_, _, err := readMeminfoKBFrom(p)
			if err == nil {
				t.Fatal("expected error for bad MemTotal")
			}
		},
	)
	t.Run(
		"bad_memavailable_value",
		func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "meminfo")
			if err := os.WriteFile(
				p,
				[]byte("MemTotal: 1000 kB\nMemAvailable: bad kB\n"),
				0o644,
			); err != nil {
				t.Fatal(err)
			}

			_, _, err := readMeminfoKBFrom(p)
			if err == nil {
				t.Fatal("expected error for bad MemAvailable")
			}
		},
	)
}

func TestGetSystemInfo_InjectablePaths(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()

	uptimePath := filepath.Join(tmp, "uptime")
	loadAvgPath := filepath.Join(tmp, "loadavg")
	meminfoPath := filepath.Join(tmp, "meminfo")

	if err := os.WriteFile(uptimePath, []byte("12345.67 9999.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(loadAvgPath, []byte("0.01 0.02 0.03 1/100 9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	memContent := "MemTotal:       4096000 kB\nMemAvailable:   2048000 kB\n"
	if err := os.WriteFile(meminfoPath, []byte(memContent), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(testLogger(t), Dependencies{})
	srv.uptimePath = uptimePath
	srv.loadAvgPath = loadAvgPath
	srv.meminfoPath = meminfoPath
	cli := startTestServer(t, srv)
	res, err := cli.GetSystemInfo(context.Background(), &mwanv1.GetSystemInfoRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if res.GetUptimeSeconds() != 12345 {
		t.Fatalf("uptime_seconds=%d want 12345", res.GetUptimeSeconds())
	}

	if res.GetLoadAverage() != "0.01 0.02 0.03" {
		t.Fatalf("load_average=%q want '0.01 0.02 0.03'", res.GetLoadAverage())
	}

	wantTotal := int64(4096000 * 1024)
	wantUsed := int64((4096000 - 2048000) * 1024)
	if res.GetMemoryTotalBytes() != wantTotal {
		t.Fatalf("memory_total=%d want %d", res.GetMemoryTotalBytes(), wantTotal)
	}

	if res.GetMemoryUsedBytes() != wantUsed {
		t.Fatalf("memory_used=%d want %d", res.GetMemoryUsedBytes(), wantUsed)
	}

	if res.GetHostname() == "" {
		t.Fatal("hostname should not be empty")
	}

	if res.GetDiskTotalBytes() <= 0 {
		t.Fatal("disk_total should be > 0")
	}
}

func TestGetSystemInfo_UptimeError(t *testing.T) {
	t.Parallel()
	srv := NewServer(testLogger(t), Dependencies{})
	srv.uptimePath = filepath.Join(t.TempDir(), "nope")
	cli := startTestServer(t, srv)
	_, err := cli.GetSystemInfo(context.Background(), &mwanv1.GetSystemInfoRequest{})
	if err == nil || status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal, got %v", err)
	}
}

func TestGetSystemInfo_LoadAvgError(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	uptimePath := filepath.Join(tmp, "uptime")
	if err := os.WriteFile(uptimePath, []byte("100.0 200.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(testLogger(t), Dependencies{})
	srv.uptimePath = uptimePath
	srv.loadAvgPath = filepath.Join(tmp, "nope")
	cli := startTestServer(t, srv)
	_, err := cli.GetSystemInfo(context.Background(), &mwanv1.GetSystemInfoRequest{})
	if err == nil || status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal, got %v", err)
	}
}

func TestGetSystemInfo_MeminfoError(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	uptimePath := filepath.Join(tmp, "uptime")
	loadAvgPath := filepath.Join(tmp, "loadavg")
	if err := os.WriteFile(uptimePath, []byte("100.0 200.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(loadAvgPath, []byte("0.1 0.2 0.3 1/50 123\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(testLogger(t), Dependencies{})
	srv.uptimePath = uptimePath
	srv.loadAvgPath = loadAvgPath
	srv.meminfoPath = filepath.Join(tmp, "nope")
	cli := startTestServer(t, srv)
	_, err := cli.GetSystemInfo(context.Background(), &mwanv1.GetSystemInfoRequest{})
	if err == nil || status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal, got %v", err)
	}
}

func TestGetSystemInfo_StatfsError(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	uptimePath := filepath.Join(tmp, "uptime")
	loadAvgPath := filepath.Join(tmp, "loadavg")
	meminfoPath := filepath.Join(tmp, "meminfo")
	if err := os.WriteFile(uptimePath, []byte("100.0 200.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(loadAvgPath, []byte("0.1 0.2 0.3 1/50 123\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		meminfoPath,
		[]byte("MemTotal: 1000 kB\nMemAvailable: 500 kB\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(testLogger(t), Dependencies{})
	srv.uptimePath = uptimePath
	srv.loadAvgPath = loadAvgPath
	srv.meminfoPath = meminfoPath
	srv.statfsPath = filepath.Join(tmp, "nonexistent-mount")
	cli := startTestServer(t, srv)
	_, err := cli.GetSystemInfo(context.Background(), &mwanv1.GetSystemInfoRequest{})
	if err == nil || status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal, got %v", err)
	}
}
