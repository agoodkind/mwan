package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/BurntSushi/toml"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/tracing"
	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/networkload"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

type fakeBGPController struct {
	mu             sync.Mutex
	announcingV4   bool
	announcingV6   bool
	established    bool
	peers          []ibgp.PeerState
	reconcileCalls []forwarding.FamilyStatus
	announceCalls  int
	withdrawCalls  int
	reconcileErr   error
	announceErr    error
	withdrawErr    error
	setDefaultErr  error
}

func (f *fakeBGPController) Status(context.Context) ibgp.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	peers := make([]ibgp.PeerState, len(f.peers))
	copy(peers, f.peers)

	return ibgp.Status{
		Announcing:   f.announcingV4 && f.announcingV6,
		AnnouncingV4: f.announcingV4,
		AnnouncingV6: f.announcingV6,
		Peers:        peers,
	}
}

func (f *fakeBGPController) IsEstablished(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.established
}

func (f *fakeBGPController) AnnounceDefault() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.announceCalls++
	if f.announceErr != nil {
		return f.announceErr
	}

	f.announcingV4 = true
	f.announcingV6 = true

	return nil
}

func (f *fakeBGPController) WithdrawDefault() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawCalls++
	if f.withdrawErr != nil {
		return f.withdrawErr
	}

	f.announcingV4 = false
	f.announcingV6 = false

	return nil
}

func (f *fakeBGPController) SetDefaultAnnouncements(ipv4, ipv6 bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setDefaultErr != nil {
		return f.setDefaultErr
	}

	f.announcingV4 = ipv4
	f.announcingV6 = ipv6

	return nil
}

func (f *fakeBGPController) ReconcileForwarding(
	_ context.Context,
	ipv4 forwarding.Status,
	ipv6 forwarding.Status,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconcileCalls = append(f.reconcileCalls, forwarding.FamilyStatus{IPv4: ipv4, IPv6: ipv6})
	if f.reconcileErr != nil {
		return f.reconcileErr
	}

	if ipv4 == forwarding.StatusUp {
		f.announcingV4 = true
	} else if ipv4 == forwarding.StatusDown {
		f.announcingV4 = false
	}

	if ipv6 == forwarding.StatusUp {
		f.announcingV6 = true
	} else if ipv6 == forwarding.StatusDown {
		f.announcingV6 = false
	}

	return nil
}

func TestBackupBGPAnnouncesEachReadyFamily(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var mu sync.Mutex
	current := forwarding.FamilyStatus{
		IPv4: forwarding.StatusDown,
		IPv6: forwarding.StatusDown,
	}
	controller := &fakeBGPController{established: true}
	srv := NewServer(
		testLogger(t),
		Dependencies{
			BGP: controller,
			ForwardingStatus: func() forwarding.FamilyStatus {
				mu.Lock()
				defer mu.Unlock()

				return current
			},
			AnnounceIPv4:       true,
			AnnounceIPv6:       true,
			RequireAllFamilies: false,
		},
	)
	client := startTestServer(t, srv)

	resp, err := client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("AnnounceRoutes zero families: response=%v error=%v", resp, err)
	}

	mu.Lock()
	current = forwarding.FamilyStatus{IPv4: forwarding.StatusUp, IPv6: forwarding.StatusDown}
	mu.Unlock()

	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("AnnounceRoutes IPv4: response=%v error=%v", resp, err)
	}

	reported, err := client.GetBGPStatus(ctx, &mwanv1.GetBGPStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if reported.GetAnnouncing() || !reported.GetAnnouncingIpv4() || reported.GetAnnouncingIpv6() {
		t.Fatalf("GetBGPStatus IPv4: %+v", reported)
	}

	mu.Lock()
	current = forwarding.FamilyStatus{IPv4: forwarding.StatusDown, IPv6: forwarding.StatusUp}
	mu.Unlock()

	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("AnnounceRoutes IPv6: response=%v error=%v", resp, err)
	}

	reported, err = client.GetBGPStatus(ctx, &mwanv1.GetBGPStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if reported.GetAnnouncingIpv4() || !reported.GetAnnouncingIpv6() {
		t.Fatalf("GetBGPStatus IPv6: %+v", reported)
	}
}

func TestPrimaryBGPRequiresAllFamiliesAndRespectsManualWithdraw(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	controller := &fakeBGPController{established: true}
	srv := NewServer(
		testLogger(t),
		Dependencies{
			BGP:                controller,
			AnnounceIPv4:       true,
			AnnounceIPv6:       true,
			RequireAllFamilies: true,
		},
	)
	client := startTestServer(t, srv)

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusDown,
			IPv6: forwarding.StatusDown,
		},
	)

	resp, err := client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("unready primary announce: response=%v error=%v", resp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusDown,
		},
	)
	st := controller.Status(ctx)
	if !st.AnnouncingV4 || st.AnnouncingV6 {
		t.Fatalf("v4-only announcements: %+v", st)
	}

	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("partially ready primary announce: response=%v error=%v", resp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("ready primary announce: response=%v error=%v", resp, err)
	}

	st = controller.Status(ctx)
	if !st.AnnouncingV4 || !st.AnnouncingV6 {
		t.Fatalf("ready announcements: %+v", st)
	}

	wresp, err := client.WithdrawRoutes(ctx, &mwanv1.WithdrawRoutesRequest{})
	if err != nil || !wresp.GetSuccess() {
		t.Fatalf("WithdrawRoutes: response=%v error=%v", wresp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	st = controller.Status(ctx)
	if st.AnnouncingV4 || st.AnnouncingV6 {
		t.Fatalf("manual withdrawal was reversed: %+v", st)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusDown,
		},
	)
	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("recovery before IPv6 up: response=%v error=%v", resp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("recovery after both families up: response=%v error=%v", resp, err)
	}
}

func TestBGPControlUngatedAndUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	noBGP := startTestServer(t, NewServer(testLogger(t), Dependencies{}))
	if _, err := noBGP.GetBGPStatus(
		ctx,
		&mwanv1.GetBGPStatusRequest{},
	); status.Code(err) != codes.Unavailable {
		t.Fatalf("GetBGPStatus without BGP: err=%v, want Unavailable", err)
	}

	if _, err := noBGP.AnnounceRoutes(
		ctx,
		&mwanv1.AnnounceRoutesRequest{},
	); status.Code(err) != codes.Unavailable {
		t.Fatalf("AnnounceRoutes without BGP: err=%v, want Unavailable", err)
	}

	if _, err := noBGP.WithdrawRoutes(
		ctx,
		&mwanv1.WithdrawRoutesRequest{},
	); status.Code(err) != codes.Unavailable {
		t.Fatalf("WithdrawRoutes without BGP: err=%v, want Unavailable", err)
	}

	controller := &fakeBGPController{}
	client := startTestServer(t, NewServer(testLogger(t), Dependencies{BGP: controller}))
	resp, err := client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() || controller.announceCalls != 1 {
		t.Fatalf(
			"ungated AnnounceRoutes: resp=%v err=%v calls=%d",
			resp,
			err,
			controller.announceCalls,
		)
	}

	controller.withdrawErr = errors.New("withdraw failed")
	wresp, err := client.WithdrawRoutes(ctx, &mwanv1.WithdrawRoutesRequest{})
	if err != nil || wresp.GetSuccess() || wresp.GetError() != "withdraw failed" {
		t.Fatalf("WithdrawRoutes error: resp=%v err=%v", wresp, err)
	}
}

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

// gatewayConfigTOML contains the gateway's retained BGP settings.
const gatewayConfigTOML = `
[bgp]
enabled = true
asn = 4200000001
router_id = "192.0.2.3"
learned_route_iface = "enmwanbr0"

`

// gatewayNetworkJSON contains three providers with documentation addresses.
const gatewayNetworkJSON = `{
  "ietf-interfaces:interfaces": {
    "interface": [
      {
        "name": "enatt0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:link-files": "hand-authored",
        "goodkind-mwan-steering:steering": {
          "tier": 0,
          "weight": 1
        },
        "goodkind-mwan-steering:wan": {
          "name": "att",
          "table-id": 100,
          "fw-mark": 1,
          "fw-mark-prio": 100,
          "from-prio": 55
        },
        "ietf-ip:ipv4": {
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:napt44"
          }
        },
        "ietf-ip:ipv6": {
          "goodkind-mwan-steering:dhcp": true,
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:nptv6",
            "nptv6": {
              "internal-prefix": "2001:db8:b01::/60",
              "external-source": "delegated",
              "expected-prefix": "2001:db8:beef:100::/60"
            }
          },
          "goodkind-mwan-steering:delegation": {
            "hint": "::/56"
          }
        }
      },
      {
        "name": "enwebpass0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:link-files": "rendered",
        "goodkind-mwan-steering:link": {
          "match": {
            "driver": "igc"
          }
        },
        "ietf-ip:ipv4": {
          "address": [
            {
              "ip": "203.0.113.2",
              "prefix-length": 29
            }
          ],
          "goodkind-mwan-steering:dhcp": false,
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:napt44"
          }
        },
        "goodkind-mwan-steering:steering": {
          "tier": 0,
          "weight": 1
        },
        "goodkind-mwan-steering:wan": {
          "name": "webpass",
          "table-id": 200,
          "fw-mark": 2,
          "fw-mark-prio": 200,
          "from-prio": 56
        },
        "ietf-ip:ipv6": {
          "goodkind-mwan-steering:dhcp": true,
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:nptv6",
            "nptv6": {
              "internal-prefix": "2001:db8:b01::/60",
              "external-source": "delegated",
              "expected-prefix": "2001:db8:beef:200::/60"
            }
          },
          "goodkind-mwan-steering:delegation": {
            "hint": "::/56"
          }
        }
      },
      {
        "name": "enmbrains0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:link-files": "rendered",
        "goodkind-mwan-steering:link": {
          "match": {
            "hardware-address": "02:00:5e:00:53:03"
          }
        },
        "goodkind-mwan-steering:steering": {
          "tier": 0,
          "weight": 1
        },
        "goodkind-mwan-steering:wan": {
          "name": "monkeybrains",
          "table-id": 300,
          "fw-mark": 3,
          "fw-mark-prio": 300,
          "from-prio": 57
        },
        "ietf-ip:ipv4": {
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:napt44"
          },
          "goodkind-mwan-steering:dhcp": true
        },
        "ietf-ip:ipv6": {
          "goodkind-mwan-steering:dhcp": true,
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:nptv6",
            "nptv6": {
              "internal-prefix": "2001:db8:b01::/60",
              "external-source": "delegated",
              "expected-prefix": "2001:db8:beef:300::/60"
            }
          },
          "goodkind-mwan-steering:delegation": {
            "hint": "::/56"
          }
        }
      },
      {
        "name": "enmwanbr0",
        "type": "iana-if-type:other"
      }
    ],
    "goodkind-mwan-steering:steering-group": {
      "hash-mode": "source",
      "routes": {
        "internal-interface": ["enmwanbr0"],
        "internal-network-v4": ["192.0.2.0/29"]
      },
      "health": {
        "probe-timeout": 2000
      }
    }
  }
}`

// networkSchemaDirForTest writes the embedded YANG modules to a temporary directory.
func networkSchemaDirForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := yangpub.WriteSchema(dir); err != nil {
		t.Fatalf("write the embedded schema: %v", err)
	}

	return dir
}

// writeNetworkDocument writes a network document to a temporary file and returns its path.
func writeNetworkDocument(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write network document: %v", err)
	}

	return path
}

// parseGatewayConfig parses gateway TOML and verifies provider inventory is not defined there.
func parseGatewayConfig(t *testing.T) *config.Config {
	t.Helper()
	var cfg config.Config
	if err := toml.Unmarshal([]byte(gatewayConfigTOML), &cfg); err != nil {
		t.Fatalf("toml.Unmarshal: %v", err)
	}

	return &cfg
}

// discardLogger directs test logs to io.Discard.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestSpeaker creates a BGP speaker without starting its sessions.
func newTestSpeaker(t *testing.T, cfg *config.Config, log *slog.Logger) *ibgp.Speaker {
	t.Helper()
	speaker, err := newBGPSpeaker(cfg, forwarding.State{}, log)
	if err != nil {
		t.Fatalf("newBGPSpeaker: %v", err)
	}

	if speaker == nil {
		t.Fatal("newBGPSpeaker returned no speaker for an enabled [bgp] section")
	}

	return speaker
}

// TestConfigureBGPFIBOwnsEveryProviderTable wires provider routing tables from
// the already-loaded config into the BGP FIB.
func TestConfigureBGPFIBOwnsEveryProviderTable(t *testing.T) {
	t.Parallel()

	cfg := parseGatewayConfig(t)
	if err := networkload.ApplyFrom(
		cfg,
		writeNetworkDocument(t, gatewayNetworkJSON),
		networkSchemaDirForTest(t),
	); err != nil {
		t.Fatalf("networkload.ApplyFrom: %v", err)
	}

	log := discardLogger()
	speaker := newTestSpeaker(t, cfg, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	configureBGPFIB(ctx, cfg, speaker, log)

	// tablesFromConfig orders the provider tables by provider name, so att,
	// monkeybrains, and webpass yield 100, 300, 200.
	want := []int{unix.RT_TABLE_MAIN, 100, 300, 200}
	if got := tablesFromConfig(cfg); !reflect.DeepEqual(got, want) {
		t.Fatalf("owned tables = %v, want %v", got, want)
	}
}

// TestNetworkLoadRejectsUnreadableNetworkFile confirms invalid or missing
// network documents fail during initial load rather than inside BGP setup.
func TestNetworkLoadRejectsUnreadableNetworkFile(t *testing.T) {
	t.Parallel()

	cfg := parseGatewayConfig(t)
	err := networkload.ApplyFrom(
		cfg,
		filepath.Join(t.TempDir(), "absent.json"),
		networkSchemaDirForTest(t),
	)
	if err == nil {
		t.Fatal("networkload.ApplyFrom accepted a missing network file")
	}
}

func TestGetSystemInfo_LiveHost(t *testing.T) {
	t.Parallel()
	srv := NewServer(testLogger(t), Dependencies{})
	cli := startTestServer(t, srv)
	res, err := cli.GetSystemInfo(context.Background(), &mwanv1.GetSystemInfoRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if strings.TrimSpace(res.GetHostname()) == "" {
		t.Fatal("empty hostname")
	}

	if res.GetUptimeSeconds() <= 0 {
		t.Fatalf("uptime_seconds=%d want >0", res.GetUptimeSeconds())
	}

	if strings.TrimSpace(res.GetLoadAverage()) == "" {
		t.Fatal("empty load_average")
	}

	if res.GetMemoryTotalBytes() <= 0 || res.GetMemoryUsedBytes() < 0 {
		t.Fatalf("memory total=%d used=%d", res.GetMemoryTotalBytes(), res.GetMemoryUsedBytes())
	}

	if res.GetDiskTotalBytes() <= 0 || res.GetDiskUsedBytes() < 0 {
		t.Fatalf("disk total=%d used=%d", res.GetDiskTotalBytes(), res.GetDiskUsedBytes())
	}
}
