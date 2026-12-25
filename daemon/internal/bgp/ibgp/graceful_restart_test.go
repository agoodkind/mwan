package ibgp

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

const (
	bgpHeaderLen            = 19
	grRestartStateBit uint8 = 0x08
	grForwardingBit   uint8 = 0x80
)

type fakeRestartTimer struct {
	stopped bool
	fire    func()
}

func (f *fakeRestartTimer) Stop() bool {
	wasActive := !f.stopped
	f.stopped = true

	return wasActive
}

func reserveLocalPort(t *testing.T) int32 {
	t.Helper()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}

	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close ephemeral listener: %v", err)
	}

	return int32(port)
}

func readBGPMessage(t *testing.T, conn net.Conn) *bgppkt.BGPMessage {
	t.Helper()

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}

	header := make([]byte, bgpHeaderLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatalf("read BGP header: %v", err)
	}

	length := int(binary.BigEndian.Uint16(header[16:18]))
	if length < bgpHeaderLen {
		t.Fatalf("invalid BGP message length %d", length)
	}

	frame := make([]byte, length)
	copy(frame, header)
	if _, err := io.ReadFull(conn, frame[bgpHeaderLen:]); err != nil {
		t.Fatalf("read BGP body: %v", err)
	}

	msg, err := bgppkt.ParseBGPMessage(frame)
	if err != nil {
		t.Fatalf("parse BGP message: %v", err)
	}

	return msg
}

func writeBGPMessage(t *testing.T, conn net.Conn, msg *bgppkt.BGPMessage) {
	t.Helper()

	raw, err := msg.Serialize()
	if err != nil {
		t.Fatalf("serialize BGP message: %v", err)
	}

	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set write deadline: %v", err)
	}

	if _, err := conn.Write(raw); err != nil {
		t.Fatalf("write BGP message: %v", err)
	}
}

func extractGracefulRestartCap(t *testing.T, open *bgppkt.BGPOpen) *bgppkt.CapGracefulRestart {
	t.Helper()

	for _, opt := range open.OptParams {
		capParam, ok := opt.(*bgppkt.OptionParameterCapability)
		if !ok {
			continue
		}

		for _, capability := range capParam.Capability {
			if gr, ok := capability.(*bgppkt.CapGracefulRestart); ok {
				return gr
			}
		}
	}

	t.Fatal("BGP OPEN message omitted Graceful Restart capability")

	return nil
}

func buildPeerOpenMessage(t *testing.T, asn uint32, routerID string) *bgppkt.BGPMessage {
	t.Helper()

	id := netip.MustParseAddr(routerID)
	caps := []bgppkt.ParameterCapabilityInterface{
		bgppkt.NewCapRouteRefresh(),
		bgppkt.NewCapFourOctetASNumber(asn),
		bgppkt.NewCapMultiProtocol(bgppkt.RF_IPv4_UC),
		bgppkt.NewCapGracefulRestart(
			false,
			true,
			30,
			[]*bgppkt.CapGracefulRestartTuple{
				bgppkt.NewCapGracefulRestartTuple(bgppkt.RF_IPv4_UC, false),
			},
		),
	}
	optParam := bgppkt.NewOptionParameterCapability(caps)
	msg, err := bgppkt.NewBGPOpenMessage(
		uint16(asn),
		90,
		id,
		[]bgppkt.OptionParameterInterface{optParam},
	)
	if err != nil {
		t.Fatalf("build peer OPEN message: %v", err)
	}

	return msg
}

func TestOpenMessageGracefulRestartFlags(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		preserved forwarding.State
		wantR     bool
		wantF     bool
	}{
		{
			name:      "cold start omits R and F bits",
			preserved: forwarding.State{IPv4: false, IPv6: false},
			wantR:     false,
			wantF:     false,
		},
		{
			name:      "preserved restart sets R and F bits and sends route after EOR",
			preserved: forwarding.State{IPv4: true, IPv6: false},
			wantR:     true,
			wantF:     true,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				ctx := context.Background()
				port := reserveLocalPort(t)
				cfg := bgp.Config{
					Enabled:          true,
					RequireReady:     true,
					ASN:              65001,
					RouterID:         "10.0.0.1",
					KeepaliveSeconds: 10,
					HoldSeconds:      30,
					ListenPort:       port,
					Neighbors:        []bgp.NeighborConfig{{Address: "127.0.0.1"}},
					Announce:         bgp.AnnounceConfig{IPv4: []string{"0.0.0.0/0"}},
					GracefulRestart: bgp.GracefulRestartConfig{
						Enabled:             true,
						RestartTime:         30,
						NotificationEnabled: true,
					},
					PreservedForwarding: tc.preserved,
				}

				speaker := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
				if err := speaker.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}

				t.Cleanup(func() {
					_ = speaker.Stop(ctx)
				})

				if err := speaker.ReconcileForwarding(
					ctx,
					forwarding.StatusUp,
					forwarding.StatusUnknown,
				); err != nil {
					t.Fatalf("ReconcileForwarding: %v", err)
				}

				conn, err := net.DialTimeout(
					"tcp4",
					net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))),
					2*time.Second,
				)
				if err != nil {
					t.Fatalf("dial speaker: %v", err)
				}

				t.Cleanup(func() {
					_ = conn.Close()
				})

				writeBGPMessage(t, conn, buildPeerOpenMessage(t, 65001, "10.0.0.2"))

				msg := readBGPMessage(t, conn)
				if msg.Header.Type != bgppkt.BGP_MSG_OPEN {
					t.Fatalf(
						"first message type = %d, want OPEN (%d)",
						msg.Header.Type,
						bgppkt.BGP_MSG_OPEN,
					)
				}

				open, ok := msg.Body.(*bgppkt.BGPOpen)
				if !ok {
					t.Fatalf("message body type = %T, want *bgppkt.BGPOpen", msg.Body)
				}

				gr := extractGracefulRestartCap(t, open)
				gotR := gr.Flags&grRestartStateBit != 0

				var gotF bool

				for _, tuple := range gr.Tuples {
					if tuple.AFI == bgppkt.AFI_IP && tuple.SAFI == bgppkt.SAFI_UNICAST {
						gotF = tuple.Flags&grForwardingBit != 0
					}
				}

				if gotR != tc.wantR || gotF != tc.wantF {
					t.Fatalf(
						"BGP OPEN GracefulRestart bits = (R=%v, F=%v), want (R=%v, F=%v)",
						gotR,
						gotF,
						tc.wantR,
						tc.wantF,
					)
				}

				if !tc.wantR {
					return
				}

				writeBGPMessage(t, conn, bgppkt.NewBGPKeepAliveMessage())

				for {
					ka := readBGPMessage(t, conn)
					if ka.Header.Type == bgppkt.BGP_MSG_KEEPALIVE {
						break
					}

					t.Fatalf("expected KEEPALIVE from GoBGP, got message type %d", ka.Header.Type)
				}

				writeBGPMessage(t, conn, bgppkt.NewBGPUpdateMessage(nil, nil, nil))

				sawDefault := false
				sawEOR := false

				for !sawDefault || !sawEOR {
					next := readBGPMessage(t, conn)
					if next.Header.Type == bgppkt.BGP_MSG_KEEPALIVE {
						continue
					}

					if next.Header.Type != bgppkt.BGP_MSG_UPDATE {
						t.Fatalf("unexpected BGP message type %d", next.Header.Type)
					}

					upd, ok := next.Body.(*bgppkt.BGPUpdate)
					if !ok {
						t.Fatalf("update body type = %T", next.Body)
					}

					if len(upd.NLRI) == 0 && len(upd.WithdrawnRoutes) == 0 &&
						len(upd.PathAttributes) == 0 {
						sawEOR = true

						continue
					}

					for _, nlri := range upd.NLRI {
						if nlri.NLRI.String() == "0.0.0.0/0" {
							sawDefault = true
						}
					}
				}
			},
		)
	}
}

func TestAddPeerSetsLocalRestartingPerFamily(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	cfg.PreservedForwarding = forwarding.State{IPv4: true, IPv6: false}
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if len(fake.addPeerReqs) != 2 {
		t.Fatalf("AddPeer call count = %d; want 2", len(fake.addPeerReqs))
	}

	if !fake.addPeerReqs[0].Peer.GracefulRestart.LocalRestarting {
		t.Error("IPv4 peer LocalRestarting = false; want true")
	}

	if fake.addPeerReqs[1].Peer.GracefulRestart.LocalRestarting {
		t.Error("IPv6 peer LocalRestarting = true; want false")
	}
}

func TestDynamicPeerGroupSetsAndClearsLocalRestarting(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	cfg.Neighbors = nil
	cfg.NeighborsV6 = nil
	cfg.DynamicNeighborPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	cfg.PreservedForwarding = forwarding.State{IPv4: true, IPv6: true}
	s := newSpeakerWithFake(cfg, fake)

	var scheduledDelay time.Duration
	var timer *fakeRestartTimer
	s.afterFunc = func(d time.Duration, fn func()) sweepTimer {
		scheduledDelay = d
		timer = &fakeRestartTimer{fire: fn}

		return timer
	}

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if len(fake.addPeerGroupReqs) != 1 {
		t.Fatalf("AddPeerGroup call count = %d; want 1", len(fake.addPeerGroupReqs))
	}

	gr := fake.addPeerGroupReqs[0].PeerGroup.GracefulRestart
	if gr == nil || !gr.LocalRestarting || gr.DeferralTime != 30 {
		t.Fatalf(
			"AddPeerGroup GracefulRestart = %+v; want LocalRestarting=true DeferralTime=30",
			gr,
		)
	}

	if scheduledDelay != 30*time.Second || timer == nil {
		t.Fatalf("scheduled clear delay = %v, want 30s", scheduledDelay)
	}

	timer.fire()

	fake.mu.Lock()
	updates := append([]*apipb.UpdatePeerGroupRequest(nil), fake.updatePeerGroupReqs...)
	fake.mu.Unlock()

	if len(updates) != 1 {
		t.Fatalf("UpdatePeerGroup call count = %d; want 1", len(updates))
	}

	if updates[0].PeerGroup.GracefulRestart.LocalRestarting {
		t.Error("UpdatePeerGroup LocalRestarting = true; want false after restart window")
	}
}
