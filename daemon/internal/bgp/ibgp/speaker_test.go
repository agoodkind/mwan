package ibgp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

// fakeBGPServer captures calls into the bgpServerAPI surface. Tests
// install one via Speaker.newServer to assert that the GR-related
// fields propagate into the GoBGP API requests built by the speaker.
type fakeBGPServer struct {
	mu                        sync.Mutex
	startReq                  *apipb.StartBgpRequest
	stopReq                   *apipb.StopBgpRequest
	addPeerReqs               []*apipb.AddPeerRequest
	deletePeerReqs            []*apipb.DeletePeerRequest
	updatePeerReqs            []*apipb.UpdatePeerRequest
	addPeerGroupReqs          []*apipb.AddPeerGroupRequest
	updatePeerGroupReqs       []*apipb.UpdatePeerGroupRequest
	deletePeerGroupReqs       []*apipb.DeletePeerGroupRequest
	addDynamicNeighborReqs    []*apipb.AddDynamicNeighborRequest
	deleteDynamicNeighborReqs []*apipb.DeleteDynamicNeighborRequest
	watchRegistered           bool
	watchCallbacks            server.WatchEventMessageCallbacks

	// listPaths is what ListPath serves as the table's current best paths;
	// listPathErr fails the listing instead.
	listPaths   []*apiutil.Path
	listPathErr error
	// listPeers is what ListPeer serves as the current sessions;
	// listPeerErr fails the listing instead.
	listPeers   []*apipb.Peer
	listPeerErr error
}

func newFakeBGPServer() *fakeBGPServer {
	return &fakeBGPServer{
		mu:                     sync.Mutex{},
		startReq:               nil,
		stopReq:                nil,
		addPeerReqs:            nil,
		addPeerGroupReqs:       nil,
		updatePeerGroupReqs:    nil,
		addDynamicNeighborReqs: nil,
		watchRegistered:        false,
		listPaths:              nil,
		listPathErr:            nil,
		listPeers:              nil,
	}
}

func (f *fakeBGPServer) Serve() {}

func (f *fakeBGPServer) StartBgp(_ context.Context, r *apipb.StartBgpRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startReq = r

	return nil
}

func (f *fakeBGPServer) StopBgp(_ context.Context, r *apipb.StopBgpRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopReq = r

	return nil
}

func (f *fakeBGPServer) AddPeer(_ context.Context, r *apipb.AddPeerRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addPeerReqs = append(f.addPeerReqs, r)

	return nil
}

func (f *fakeBGPServer) DeletePeer(_ context.Context, r *apipb.DeletePeerRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletePeerReqs = append(f.deletePeerReqs, r)

	return nil
}

func (f *fakeBGPServer) UpdatePeer(
	_ context.Context,
	r *apipb.UpdatePeerRequest,
) (*apipb.UpdatePeerResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updatePeerReqs = append(f.updatePeerReqs, r)

	return &apipb.UpdatePeerResponse{}, nil
}

func (f *fakeBGPServer) AddPeerGroup(_ context.Context, r *apipb.AddPeerGroupRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addPeerGroupReqs = append(f.addPeerGroupReqs, r)

	return nil
}

func (f *fakeBGPServer) UpdatePeerGroup(
	_ context.Context,
	r *apipb.UpdatePeerGroupRequest,
) (*apipb.UpdatePeerGroupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updatePeerGroupReqs = append(f.updatePeerGroupReqs, r)

	return &apipb.UpdatePeerGroupResponse{}, nil
}

func (f *fakeBGPServer) DeletePeerGroup(
	_ context.Context,
	r *apipb.DeletePeerGroupRequest,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletePeerGroupReqs = append(f.deletePeerGroupReqs, r)

	return nil
}

func (f *fakeBGPServer) AddDynamicNeighbor(
	_ context.Context,
	r *apipb.AddDynamicNeighborRequest,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addDynamicNeighborReqs = append(f.addDynamicNeighborReqs, r)

	return nil
}

func (f *fakeBGPServer) DeleteDynamicNeighbor(
	_ context.Context,
	r *apipb.DeleteDynamicNeighborRequest,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteDynamicNeighborReqs = append(f.deleteDynamicNeighborReqs, r)

	return nil
}

func (f *fakeBGPServer) WatchEvent(
	_ context.Context,
	callbacks server.WatchEventMessageCallbacks,
	_ ...server.WatchOption,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.watchRegistered = true
	f.watchCallbacks = callbacks

	return nil
}

func (f *fakeBGPServer) ListPeer(
	_ context.Context,
	_ *apipb.ListPeerRequest,
	fn func(*apipb.Peer),
) error {
	f.mu.Lock()
	peers := f.listPeers
	err := f.listPeerErr
	f.mu.Unlock()

	if err != nil {
		return err
	}

	for _, peer := range peers {
		fn(peer)
	}

	return nil
}

func (f *fakeBGPServer) setListPeerErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listPeerErr = err
}

func (f *fakeBGPServer) setListPeers(peers []*apipb.Peer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listPeers = peers
}

func (f *fakeBGPServer) ListPath(
	_ apiutil.ListPathRequest,
	fn func(bgppkt.NLRI, []*apiutil.Path),
) error {
	f.mu.Lock()
	paths := f.listPaths
	err := f.listPathErr
	f.mu.Unlock()
	if err != nil {
		return err
	}

	// Group per prefix like the real table listing, so a test that
	// serves several paths for one prefix exercises a multi-path
	// callback rather than one call per path.
	groups := make(map[string][]*apiutil.Path, len(paths))

	order := make([]string, 0, len(paths))
	for _, path := range paths {
		key := path.Nlri.String()
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}

		groups[key] = append(groups[key], path)
	}

	for _, key := range order {
		group := groups[key]
		fn(group[0].Nlri, group)
	}

	return nil
}

func (f *fakeBGPServer) setListPaths(paths []*apiutil.Path) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listPaths = paths
}

func (f *fakeBGPServer) emitBestPaths(paths []*apiutil.Path) {
	f.mu.Lock()
	callback := f.watchCallbacks.OnBestPath
	f.mu.Unlock()
	if callback != nil {
		callback(paths, time.Time{})
	}
}

func (f *fakeBGPServer) emitPeerUpdate(event *apiutil.WatchEventMessage_PeerEvent) {
	f.mu.Lock()
	callback := f.watchCallbacks.OnPeerUpdate
	f.mu.Unlock()
	if callback != nil {
		callback(event, time.Time{})
	}
}

func (f *fakeBGPServer) emitPathEor(path *apiutil.Path) {
	f.mu.Lock()
	callback := f.watchCallbacks.OnPathEor
	f.mu.Unlock()
	if callback != nil {
		callback(path, time.Time{})
	}
}

func (f *fakeBGPServer) AddPath(_ apiutil.AddPathRequest) ([]apiutil.AddPathResponse, error) {
	return nil, nil
}

func (f *fakeBGPServer) DeletePath(_ apiutil.DeletePathRequest) error {
	return nil
}

// discardLogger returns a logger whose output is discarded so tests do
// not pollute stderr. The level is irrelevant for the assertions.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newSpeakerWithFake returns a Speaker with the given bgp.Config wired to
// the supplied fakeBGPServer. The newServer hook bypasses the real
// GoBGP constructor so Start does not bind a TCP listener.
func newSpeakerWithFake(cfg bgp.Config, fake *fakeBGPServer) *Speaker {
	return &Speaker{
		cfg:               cfg,
		log:               discardLogger(),
		server:            nil,
		fib:               nil,
		newServer:         func(_ *slog.Logger) bgpServerAPI { return fake },
		mu:                sync.Mutex{},
		announcing:        false,
		started:           false,
		sweepArmed:        false,
		startupGraceTimer: nil,
		afterFunc:         nil,
	}
}

// baseGRConfig builds a minimal bgp.Config that drives the addPeer path
// through both v4 and v6 branches so the test can assert MpGracefulRestart
// on every AfiSafi entry.
func baseGRConfig(grEnabled bool) bgp.Config {
	return bgp.Config{
		Enabled:          true,
		ASN:              65001,
		RouterID:         "10.0.0.1",
		NextHopV6:        "",
		KeepaliveSeconds: 10,
		HoldSeconds:      30,
		ListenPort:       179,
		Neighbors:        []bgp.NeighborConfig{{Address: "10.0.0.2"}},
		NeighborsV6:      []bgp.NeighborConfig{{Address: "fd00::2"}},
		Announce: bgp.AnnounceConfig{
			IPv4: []string{"0.0.0.0/0"},
			IPv6: []string{"::/0"},
		},
		GracefulRestart: bgp.GracefulRestartConfig{
			Enabled:             grEnabled,
			RestartTime:         30,
			NotificationEnabled: true,
		},
	}
}

func TestStartRegistersDynamicPeerGroupAndNeighbors(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	cfg.DynamicNeighborPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.250.250.0/29"),
		netip.MustParsePrefix("3d06:bad:b01:fe::/64"),
	}
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if got, want := len(fake.addPeerReqs), 2; got != want {
		t.Fatalf("AddPeer call count = %d, want %d", got, want)
	}

	if got, want := len(fake.addPeerGroupReqs), 1; got != want {
		t.Fatalf("AddPeerGroup call count = %d, want %d", got, want)
	}

	peerGroup := fake.addPeerGroupReqs[0].PeerGroup
	if peerGroup == nil || peerGroup.Conf == nil {
		t.Fatal("dynamic peer group configuration is nil")
	}

	if got, want := peerGroup.Conf.PeerAsn, cfg.ASN; got != want {
		t.Fatalf("dynamic peer group ASN = %d, want %d", got, want)
	}

	if peerGroup.Transport == nil || !peerGroup.Transport.PassiveMode {
		t.Fatal("dynamic peer group must be passive")
	}

	if got, want := len(peerGroup.AfiSafis), 2; got != want {
		t.Fatalf("dynamic peer group AFI-SAFI count = %d, want %d", got, want)
	}

	for index, afiSafi := range peerGroup.AfiSafis {
		if afiSafi.MpGracefulRestart == nil || afiSafi.MpGracefulRestart.Config == nil {
			t.Fatalf("dynamic peer group AFI-SAFI[%d] MP graceful restart is nil", index)
		}

		if !afiSafi.MpGracefulRestart.Config.Enabled {
			t.Errorf(
				"dynamic peer group AFI-SAFI[%d] MP graceful restart enabled = false, want true",
				index,
			)
		}
	}

	if got, want := len(fake.addDynamicNeighborReqs), len(
		cfg.DynamicNeighborPrefixes,
	); got != want {
		t.Fatalf("AddDynamicNeighbor call count = %d, want %d", got, want)
	}

	for index, prefix := range cfg.DynamicNeighborPrefixes {
		dynamicNeighbor := fake.addDynamicNeighborReqs[index].DynamicNeighbor
		if dynamicNeighbor == nil {
			t.Fatalf("AddDynamicNeighbor[%d] is nil", index)
		}

		if got, want := dynamicNeighbor.Prefix, prefix.String(); got != want {
			t.Fatalf("AddDynamicNeighbor[%d] prefix = %q, want %q", index, got, want)
		}

		if got, want := dynamicNeighbor.PeerGroup, dynamicPeerGroupName; got != want {
			t.Fatalf("AddDynamicNeighbor[%d] peer group = %q, want %q", index, got, want)
		}
	}
}

// TestStatus_ReportsTheSessionAddressForDynamicPeers pins the address a
// peer is reported under. GoBGP leaves the configured address zero for a
// neighbor it accepted from a dynamic prefix and carries the router's
// address only in the session state; reporting the configured one named
// every dynamic session "invalid IP", which the management surface could
// not key. A configured neighbor whose session state carries no address
// still reports its configured address.
func TestStatus_ReportsTheSessionAddressForDynamicPeers(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(false)
	cfg.DynamicNeighborPrefixes = []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")}
	s := newSpeakerWithFake(cfg, fake)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	fake.setListPeers([]*apipb.Peer{
		{
			Conf: &apipb.PeerConf{NeighborAddress: netip.Addr{}.String()},
			State: &apipb.PeerState{
				NeighborAddress: "10.250.250.4",
				SessionState:    apipb.PeerState_SESSION_STATE_ESTABLISHED,
			},
		},
		{
			Conf: &apipb.PeerConf{NeighborAddress: "10.0.0.2"},
			State: &apipb.PeerState{
				NeighborAddress: "",
				SessionState:    apipb.PeerState_SESSION_STATE_ACTIVE,
			},
		},
	})

	st := s.Status(t.Context())

	if len(st.Peers) != 2 {
		t.Fatalf("peers = %+v", st.Peers)
	}

	if st.Peers[0].Address != "10.250.250.4" || !st.Peers[0].Established {
		t.Fatalf("dynamic peer = %+v, want its session address, established", st.Peers[0])
	}

	if st.Peers[1].Address != "10.0.0.2" || st.Peers[1].Established {
		t.Fatalf("configured peer = %+v, want its configured address, not established", st.Peers[1])
	}
}

func TestPeers_DistinguishesEmptyFromFailureAndStopped(t *testing.T) {
	fake := newFakeBGPServer()
	s := newSpeakerWithFake(baseGRConfig(false), fake)

	if _, err := s.Peers(t.Context()); !errors.Is(err, errSpeakerNotStarted) {
		t.Fatalf("stopped Peers error = %v, want errSpeakerNotStarted", err)
	}

	if err := s.Start(t.Context()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	peers, err := s.Peers(t.Context())
	if err != nil || len(peers) != 0 {
		t.Fatalf("empty Peers = (%+v, %v), want empty slice and nil error", peers, err)
	}

	fake.setListPeers([]*apipb.Peer{
		{
			Conf:  &apipb.PeerConf{NeighborAddress: "10.0.0.2"},
			State: &apipb.PeerState{SessionState: apipb.PeerState_SESSION_STATE_ESTABLISHED},
		},
		{
			Conf:  &apipb.PeerConf{NeighborAddress: "10.0.0.3"},
			State: &apipb.PeerState{SessionState: apipb.PeerState_SESSION_STATE_ACTIVE},
		},
	})
	peers, err = s.Peers(t.Context())
	if err != nil || len(peers) != 2 {
		t.Fatalf("populated Peers = (%+v, %v), want 2 peers and nil error", peers, err)
	}

	if !peers[0].Established || peers[1].Established {
		t.Fatalf("unexpected Established flags: %+v", peers)
	}

	wantErr := errors.New("gobgp unavailable")
	fake.setListPeerErr(wantErr)
	if _, err := s.Peers(t.Context()); !errors.Is(err, wantErr) {
		t.Fatalf("failed Peers error = %v, want %v", err, wantErr)
	}
}

func TestDynamicPeerGroupOmitsMpGracefulRestartWhenDisabled(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(false)
	cfg.DynamicNeighborPrefixes = []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")}
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if got, want := len(fake.addPeerGroupReqs), 1; got != want {
		t.Fatalf("AddPeerGroup call count = %d, want %d", got, want)
	}

	for index, afiSafi := range fake.addPeerGroupReqs[0].PeerGroup.AfiSafis {
		if afiSafi.MpGracefulRestart != nil {
			t.Errorf(
				"dynamic peer group AFI-SAFI[%d] MP graceful restart = %+v, want nil",
				index,
				afiSafi.MpGracefulRestart,
			)
		}
	}
}

func watchPath(t *testing.T, peer string, prefix netip.Prefix, withdrawn bool) *apiutil.Path {
	t.Helper()
	nlri, err := bgppkt.NewIPAddrPrefix(prefix)
	if err != nil {
		t.Fatalf("create NLRI: %v", err)
	}

	nextHop := netip.MustParseAddr(peer)
	attribute, err := bgppkt.NewPathAttributeMpReachNLRI(
		bgppkt.RF_IPv6_UC,
		[]bgppkt.PathNLRI{{NLRI: nlri}},
		nextHop,
	)
	if err != nil {
		t.Fatalf("create MP_REACH_NLRI: %v", err)
	}

	return &apiutil.Path{
		Family:      bgppkt.RF_IPv6_UC,
		Nlri:        nlri,
		Attrs:       []bgppkt.PathAttributeInterface{attribute},
		Withdrawal:  withdrawn,
		PeerAddress: nextHop,
	}
}

func peerStateEvent(peer string, state bgppkt.FSMState) *apiutil.WatchEventMessage_PeerEvent {
	return &apiutil.WatchEventMessage_PeerEvent{
		Type: apiutil.PEER_EVENT_STATE,
		Peer: apiutil.Peer{
			State: apiutil.PeerState{
				NeighborAddress: netip.MustParseAddr(peer),
				SessionState:    state,
			},
		},
	}
}

func TestStartPropagatesGracefulRestartToGlobal(t *testing.T) {
	t.Parallel()
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if fake.startReq == nil {
		t.Fatal("StartBgp was not called")
	}

	if fake.startReq.Global == nil {
		t.Fatal("StartBgp called with nil Global")
	}

	gr := fake.startReq.Global.GracefulRestart
	if gr == nil {
		t.Fatal("Global.GracefulRestart is nil; expected GR config to propagate")
	}

	if !gr.Enabled {
		t.Error("Global.GracefulRestart.Enabled = false; want true")
	}

	if gr.RestartTime != 30 {
		t.Errorf("Global.GracefulRestart.RestartTime = %d; want 30", gr.RestartTime)
	}

	if gr.DeferralTime != 30 {
		t.Errorf("Global.GracefulRestart.DeferralTime = %d; want 30", gr.DeferralTime)
	}

	if !gr.NotificationEnabled {
		t.Error("Global.GracefulRestart.NotificationEnabled = false; want true")
	}
}

func TestStartOmitsGracefulRestartWhenDisabled(t *testing.T) {
	t.Parallel()
	fake := newFakeBGPServer()
	cfg := baseGRConfig(false)
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if fake.startReq == nil {
		t.Fatal("StartBgp was not called")
	}

	if fake.startReq.Global == nil {
		t.Fatal("StartBgp called with nil Global")
	}

	if fake.startReq.Global.GracefulRestart != nil {
		t.Errorf(
			"Global.GracefulRestart = %+v; want nil when GR disabled",
			fake.startReq.Global.GracefulRestart,
		)
	}
}

func TestAddPeerSetsGracefulRestartAndMpGracefulRestart(t *testing.T) {
	t.Parallel()
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if len(fake.addPeerReqs) != 2 {
		t.Fatalf("AddPeer call count = %d; want 2 (one v4, one v6)", len(fake.addPeerReqs))
	}

	for i, req := range fake.addPeerReqs {
		if req.Peer == nil {
			t.Fatalf("AddPeer[%d].Peer is nil", i)
		}

		if req.Peer.GracefulRestart == nil {
			t.Errorf("AddPeer[%d].Peer.GracefulRestart is nil; want set when GR enabled", i)

			continue
		}

		if !req.Peer.GracefulRestart.Enabled {
			t.Errorf("AddPeer[%d].Peer.GracefulRestart.Enabled = false; want true", i)
		}

		if req.Peer.GracefulRestart.RestartTime != 30 {
			t.Errorf(
				"AddPeer[%d].Peer.GracefulRestart.RestartTime = %d; want 30",
				i,
				req.Peer.GracefulRestart.RestartTime,
			)
		}

		if req.Peer.GracefulRestart.DeferralTime != 30 {
			t.Errorf(
				"AddPeer[%d].Peer.GracefulRestart.DeferralTime = %d; want 30",
				i,
				req.Peer.GracefulRestart.DeferralTime,
			)
		}

		if req.Peer.GracefulRestart.LocalRestarting {
			t.Errorf(
				"AddPeer[%d].Peer.GracefulRestart.LocalRestarting = true; want false on cold start",
				i,
			)
		}

		if len(req.Peer.AfiSafis) != 1 {
			t.Fatalf("AddPeer[%d].Peer.AfiSafis len = %d; want 1", i, len(req.Peer.AfiSafis))
		}

		af := req.Peer.AfiSafis[0]
		if af.MpGracefulRestart == nil || af.MpGracefulRestart.Config == nil {
			t.Errorf(
				"AddPeer[%d] AfiSafi[0].MpGracefulRestart.Config is nil; want set when GR enabled",
				i,
			)

			continue
		}

		if !af.MpGracefulRestart.Config.Enabled {
			t.Errorf(
				"AddPeer[%d] AfiSafi[0].MpGracefulRestart.Config.Enabled = false; want true",
				i,
			)
		}
	}
}

func TestAddPeerOmitsGracefulRestartWhenDisabled(t *testing.T) {
	t.Parallel()
	fake := newFakeBGPServer()
	cfg := baseGRConfig(false)
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	for i, req := range fake.addPeerReqs {
		if req.Peer.GracefulRestart != nil {
			t.Errorf(
				"AddPeer[%d].Peer.GracefulRestart = %+v; want nil when GR disabled",
				i,
				req.Peer.GracefulRestart,
			)
		}

		for j, af := range req.Peer.AfiSafis {
			if af.MpGracefulRestart != nil {
				t.Errorf(
					"AddPeer[%d] AfiSafi[%d].MpGracefulRestart = %+v; want nil when GR disabled",
					i,
					j,
					af.MpGracefulRestart,
				)
			}
		}
	}
}

func TestStopPassesAllowGracefulRestartWhenEnabled(t *testing.T) {
	t.Parallel()
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if err := s.Stop(t.Context()); err != nil {
		t.Fatalf("Stop returned error: %v", err)
	}

	if fake.stopReq == nil {
		t.Fatal("StopBgp was not called")
	}

	if !fake.stopReq.AllowGracefulRestart {
		t.Error("StopBgpRequest.AllowGracefulRestart = false; want true when GR enabled")
	}
}

func TestStopOmitsAllowGracefulRestartWhenDisabled(t *testing.T) {
	t.Parallel()
	fake := newFakeBGPServer()
	cfg := baseGRConfig(false)
	s := newSpeakerWithFake(cfg, fake)

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start returned error: %v", err)
	}

	if err := s.Stop(t.Context()); err != nil {
		t.Fatalf("Stop returned error: %v", err)
	}

	if fake.stopReq == nil {
		t.Fatal("StopBgp was not called")
	}

	if fake.stopReq.AllowGracefulRestart {
		t.Error("StopBgpRequest.AllowGracefulRestart = true; want false when GR disabled")
	}
}

type recordingBGPServer struct {
	mu     sync.Mutex
	events []string
}

func (r *recordingBGPServer) record(event string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recordingBGPServer) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.events)
}

func (*recordingBGPServer) Serve() {}

func (r *recordingBGPServer) StartBgp(_ context.Context, _ *apipb.StartBgpRequest) error {
	r.record("StartBgp")

	return nil
}

func (r *recordingBGPServer) StopBgp(_ context.Context, _ *apipb.StopBgpRequest) error {
	r.record("StopBgp")

	return nil
}

func (r *recordingBGPServer) AddPeer(_ context.Context, req *apipb.AddPeerRequest) error {
	family := "ipv4"

	for _, afi := range req.GetPeer().GetAfiSafis() {
		if afi.GetConfig().GetFamily().GetAfi() == apipb.Family_AFI_IP6 {
			family = "ipv6"
		}
	}

	r.record("AddPeer:" + family)

	return nil
}

func (r *recordingBGPServer) DeletePeer(_ context.Context, _ *apipb.DeletePeerRequest) error {
	r.record("DeletePeer")

	return nil
}

func (r *recordingBGPServer) UpdatePeer(
	_ context.Context,
	_ *apipb.UpdatePeerRequest,
) (*apipb.UpdatePeerResponse, error) {
	r.record("UpdatePeer")

	return &apipb.UpdatePeerResponse{}, nil
}

func (r *recordingBGPServer) AddPeerGroup(_ context.Context, _ *apipb.AddPeerGroupRequest) error {
	r.record("AddPeerGroup")

	return nil
}

func (r *recordingBGPServer) UpdatePeerGroup(
	_ context.Context,
	_ *apipb.UpdatePeerGroupRequest,
) (*apipb.UpdatePeerGroupResponse, error) {
	r.record("UpdatePeerGroup")

	return &apipb.UpdatePeerGroupResponse{}, nil
}

func (r *recordingBGPServer) DeletePeerGroup(
	_ context.Context,
	_ *apipb.DeletePeerGroupRequest,
) error {
	r.record("DeletePeerGroup")

	return nil
}

func (r *recordingBGPServer) AddDynamicNeighbor(
	_ context.Context,
	_ *apipb.AddDynamicNeighborRequest,
) error {
	r.record("AddDynamicNeighbor")

	return nil
}

func (r *recordingBGPServer) DeleteDynamicNeighbor(
	_ context.Context,
	_ *apipb.DeleteDynamicNeighborRequest,
) error {
	r.record("DeleteDynamicNeighbor")

	return nil
}

func (r *recordingBGPServer) WatchEvent(
	_ context.Context,
	_ server.WatchEventMessageCallbacks,
	_ ...server.WatchOption,
) error {
	r.record("WatchEvent")

	return nil
}

func (r *recordingBGPServer) ListPeer(
	_ context.Context,
	_ *apipb.ListPeerRequest,
	_ func(*apipb.Peer),
) error {
	r.record("ListPeer")

	return nil
}

func (r *recordingBGPServer) AddPath(
	req apiutil.AddPathRequest,
) ([]apiutil.AddPathResponse, error) {
	for _, path := range req.Paths {
		if path.Family == bgppkt.RF_IPv6_UC {
			r.record("AddPath:ipv6")
		} else {
			r.record("AddPath:ipv4")
		}
	}

	return nil, nil
}

func (r *recordingBGPServer) DeletePath(req apiutil.DeletePathRequest) error {
	for _, path := range req.Paths {
		if path.Family == bgppkt.RF_IPv6_UC {
			r.record("DeletePath:ipv6")
		} else {
			r.record("DeletePath:ipv4")
		}
	}

	return nil
}

func (*recordingBGPServer) ListPath(
	_ apiutil.ListPathRequest,
	_ func(bgppkt.NLRI, []*apiutil.Path),
) error {
	return nil
}

func newRecordingSpeaker(cfg bgp.Config, rec *recordingBGPServer) *Speaker {
	speaker := New(cfg, discardLogger())
	speaker.newServer = func(_ *slog.Logger) bgpServerAPI { return rec }

	return speaker
}

func readinessTestConfig() bgp.Config {
	cfg := baseGRConfig(true)
	cfg.RequireReady = true
	cfg.NextHopV6 = "fd00::1"
	cfg.DynamicNeighborPrefixes = []netip.Prefix{netip.MustParsePrefix("fd00::/64")}

	return cfg
}

func TestRequireReadyDelaysPeeringWhileUndetermined(t *testing.T) {
	rec := &recordingBGPServer{}
	speaker := newRecordingSpeaker(readinessTestConfig(), rec)
	ctx := context.Background()
	undetermined := forwarding.StatusUnknown

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := speaker.ReconcileForwarding(ctx, undetermined, undetermined); err != nil {
		t.Fatalf("ReconcileForwarding unknown: %v", err)
	}

	if events := rec.snapshot(); len(events) != 0 {
		t.Fatalf("events while undetermined = %v, want empty", events)
	}

	status := speaker.Status(ctx)
	if status.Announcing || status.AnnouncingV4 || status.AnnouncingV6 || len(status.Peers) != 0 {
		t.Fatalf("Status while undetermined = %+v", status)
	}

	if err := speaker.Stop(ctx); err != nil {
		t.Fatalf("Stop before peering: %v", err)
	}

	if events := rec.snapshot(); len(events) != 0 {
		t.Fatalf("events after Stop before StartBgp = %v, want empty", events)
	}
}

func TestRequireReadyPopulatesRIBBeforeAddingPeers(t *testing.T) {
	rec := &recordingBGPServer{}
	speaker := newRecordingSpeaker(readinessTestConfig(), rec)
	ctx := context.Background()
	ready := forwarding.StatusUp
	undetermined := forwarding.StatusUnknown

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := speaker.ReconcileForwarding(ctx, ready, undetermined); err != nil {
		t.Fatalf("ReconcileForwarding IPv4 up: %v", err)
	}

	wantV4 := []string{"StartBgp", "WatchEvent", "AddPath:ipv4", "AddPeer:ipv4"}
	if got := rec.snapshot(); !slices.Equal(got, wantV4) {
		t.Fatalf("events after IPv4 up = %v, want %v", got, wantV4)
	}

	if err := speaker.ReconcileForwarding(ctx, ready, ready); err != nil {
		t.Fatalf("ReconcileForwarding IPv6 up: %v", err)
	}

	wantBoth := []string{
		"StartBgp",
		"WatchEvent",
		"AddPath:ipv4",
		"AddPeer:ipv4",
		"AddPath:ipv6",
		"AddPeer:ipv6",
		"AddPeerGroup",
		"AddDynamicNeighbor",
	}
	if got := rec.snapshot(); !slices.Equal(got, wantBoth) {
		t.Fatalf("events after both ready = %v, want %v", got, wantBoth)
	}
}

func TestRequireReadyActivatesPeerWithEmptyRIBWhenNotReady(t *testing.T) {
	rec := &recordingBGPServer{}
	speaker := newRecordingSpeaker(readinessTestConfig(), rec)
	ctx := context.Background()
	notReady := forwarding.StatusDown

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := speaker.ReconcileForwarding(ctx, notReady, notReady); err != nil {
		t.Fatalf("ReconcileForwarding down: %v", err)
	}

	want := []string{
		"StartBgp",
		"WatchEvent",
		"AddPeer:ipv4",
		"AddPeer:ipv6",
		"AddPeerGroup",
		"AddDynamicNeighbor",
	}
	if got := rec.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("events after not ready = %v, want %v", got, want)
	}
}

func TestSpeakerReloadAddsUpdatesAndDeletesPeersWithoutRestart(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	cfg.Neighbors = []bgp.NeighborConfig{
		{Address: "10.0.0.2"},
		{Address: "10.0.0.3"},
	}
	cfg.NeighborsV6 = []bgp.NeighborConfig{
		{Address: "fd00::2"},
	}
	cfg.DynamicNeighborPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.10.0.0/24"),
	}

	speaker := newSpeakerWithFake(cfg, fake)
	ctx := context.Background()
	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Clear startup AddPeer / AddDynamicNeighbor calls so assertions cover Reload only.
	fake.mu.Lock()
	fake.addPeerReqs = nil
	fake.addDynamicNeighborReqs = nil
	fake.mu.Unlock()

	// Reload: delete 10.0.0.3, add 10.0.0.4, keep 10.0.0.2 and fd00::2 with updated
	// timers + GR restart time, and swap dynamic neighbor prefix.
	next := cfg
	next.KeepaliveSeconds = 5
	next.HoldSeconds = 15
	next.GracefulRestart.RestartTime = 60
	next.Neighbors = []bgp.NeighborConfig{
		{Address: "10.0.0.2"},
		{Address: "10.0.0.4"},
	}
	next.DynamicNeighborPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/24"),
	}

	if err := speaker.Reload(ctx, next); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()

	if fake.stopReq != nil {
		t.Fatalf("Reload stopped GoBGP: %+v", fake.stopReq)
	}

	if len(fake.deletePeerReqs) != 1 || fake.deletePeerReqs[0].GetAddress() != "10.0.0.3" {
		t.Fatalf("DeletePeer requests = %+v, want [10.0.0.3]", fake.deletePeerReqs)
	}

	if len(fake.addPeerReqs) != 1 ||
		fake.addPeerReqs[0].GetPeer().GetConf().GetNeighborAddress() != "10.0.0.4" {
		t.Fatalf("AddPeer requests = %+v, want [10.0.0.4]", fake.addPeerReqs)
	}

	if fake.addPeerReqs[0].GetPeer().GetGracefulRestart().GetLocalRestarting() {
		t.Fatal("runtime-added peer set LocalRestarting=true")
	}

	if len(fake.updatePeerReqs) != 2 {
		t.Fatalf(
			"UpdatePeer requests = %d, want 2 (10.0.0.2 and fd00::2)",
			len(fake.updatePeerReqs),
		)
	}

	for _, req := range fake.updatePeerReqs {
		if got := req.GetPeer().GetTimers().GetConfig().GetHoldTime(); got != 15 {
			t.Fatalf("updated peer hold time = %d, want 15", got)
		}

		if got := req.GetPeer().GetGracefulRestart().GetRestartTime(); got != 60 {
			t.Fatalf("updated peer GR restart time = %d, want 60", got)
		}
	}

	if len(fake.updatePeerGroupReqs) != 1 {
		t.Fatalf("UpdatePeerGroup requests = %d, want 1", len(fake.updatePeerGroupReqs))
	}

	if len(fake.deleteDynamicNeighborReqs) != 1 ||
		fake.deleteDynamicNeighborReqs[0].GetPrefix() != "10.10.0.0/24" {
		t.Fatalf(
			"DeleteDynamicNeighbor requests = %+v, want [10.10.0.0/24]",
			fake.deleteDynamicNeighborReqs,
		)
	}

	if len(fake.addDynamicNeighborReqs) != 1 ||
		fake.addDynamicNeighborReqs[0].GetDynamicNeighbor().GetPrefix() != "10.20.0.0/24" {
		t.Fatalf(
			"AddDynamicNeighbor requests = %+v, want [10.20.0.0/24]",
			fake.addDynamicNeighborReqs,
		)
	}
}

func TestSpeakerReloadRejectsGlobalRestartOnlyChanges(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	speaker := newSpeakerWithFake(cfg, fake)
	ctx := context.Background()
	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	changedASN := cfg
	changedASN.ASN = 65099
	if err := speaker.Reload(ctx, changedASN); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("Reload with changed ASN = %v, want %v", err, ErrRestartRequired)
	}

	changedRouterID := cfg
	changedRouterID.RouterID = "10.0.0.99"
	if err := speaker.Reload(ctx, changedRouterID); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("Reload with changed RouterID = %v, want %v", err, ErrRestartRequired)
	}
}
