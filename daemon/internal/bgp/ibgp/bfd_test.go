package ibgp

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/notify"
)

type bfdTestNotifier struct {
	mu       sync.Mutex
	active   map[string]bool
	notified []notify.Event
	resolved []string
}

func newBFDTestNotifier() *bfdTestNotifier {
	return &bfdTestNotifier{
		mu:       sync.Mutex{},
		active:   make(map[string]bool),
		notified: nil,
		resolved: nil,
	}
}

func (n *bfdTestNotifier) Notify(_ context.Context, event notify.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.active[event.Kind+"|"+event.Key] = true
	n.notified = append(n.notified, event)
}

func (n *bfdTestNotifier) Resolve(
	_ context.Context,
	kind string,
	key string,
	_ string,
	_ ...slog.Attr,
) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.active, kind+"|"+key)
	n.resolved = append(n.resolved, kind+"|"+key)
}

func (n *bfdTestNotifier) Active(kind, key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.active[kind+"|"+key]
}

type blockingStopFakeBGPServer struct {
	*fakeBGPServer

	stopEntered chan struct{}
	releaseStop chan struct{}
}

func (b *blockingStopFakeBGPServer) StopBgp(
	ctx context.Context,
	r *apipb.StopBgpRequest,
) error {
	close(b.stopEntered)
	<-b.releaseStop

	return b.fakeBGPServer.StopBgp(ctx, r)
}

func TestStaticNeighborBFDAndLinkLocalBinding(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := bgp.Config{
		Enabled:          true,
		ASN:              65001,
		RouterID:         "10.250.250.3",
		KeepaliveSeconds: 10,
		HoldSeconds:      30,
		ListenPort:       179,
		Neighbors: []bgp.NeighborConfig{
			{
				Address:   "10.250.250.1",
				Interface: "enmwanbr0",
				BFD: &bfd.Timers{
					MinTxMillis: 100,
					MinRxMillis: 300,
					Multiplier:  5,
				},
			},
			{
				Address: "10.250.250.2",
			},
		},
		NeighborsV6: []bgp.NeighborConfig{
			{
				Address:   "fe80::1",
				Interface: "enmwanbr0",
				BFD: &bfd.Timers{
					MinTxMillis: 200,
					MinRxMillis: 250,
					Multiplier:  3,
				},
			},
			{
				Address:   "fe80::2",
				Interface: "enmwanbr0",
			},
		},
	}

	speaker := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speaker.newServer = func(*slog.Logger) bgpServerAPI { return fake }

	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if got, want := len(fake.addPeerReqs), 4; got != want {
		t.Fatalf("AddPeer count = %d, want %d", got, want)
	}

	v4BFD := fake.addPeerReqs[0].GetPeer()
	if v4BFD.GetConf().GetNeighborAddress() != "10.250.250.1" {
		t.Fatalf("v4 BFD addr = %q, want 10.250.250.1", v4BFD.GetConf().GetNeighborAddress())
	}

	if v4BFD.GetTransport().GetBindInterface() != "enmwanbr0" {
		t.Fatalf(
			"v4 BFD BindInterface = %q, want enmwanbr0",
			v4BFD.GetTransport().GetBindInterface(),
		)
	}

	if bfdCfg := v4BFD.GetBfd(); bfdCfg == nil || !bfdCfg.GetEnabled() ||
		bfdCfg.GetPort() != bfdSingleHopPort || bfdCfg.GetMultihop() ||
		bfdCfg.GetDesiredMinimumTxInterval() != 100000 ||
		bfdCfg.GetRequiredMinimumReceive() != 300000 ||
		bfdCfg.GetDetectionMultiplier() != 5 {
		t.Fatalf("v4 BFD config = %+v", bfdCfg)
	}

	v4Plain := fake.addPeerReqs[1].GetPeer()
	if v4Plain.GetBfd() != nil {
		t.Fatalf("plain v4 peer unexpectedly set BFD: %+v", v4Plain.GetBfd())
	}

	if v4Plain.GetTransport() != nil {
		t.Fatalf("plain v4 peer unexpectedly set Transport: %+v", v4Plain.GetTransport())
	}

	v6LinkLocalBFD := fake.addPeerReqs[2].GetPeer()
	if got, want := v6LinkLocalBFD.GetConf().GetNeighborAddress(), "fe80::1%enmwanbr0"; got != want {
		t.Fatalf("link-local v6 BFD addr = %q, want %q", got, want)
	}

	if v6LinkLocalBFD.GetTransport().GetBindInterface() != "enmwanbr0" {
		t.Fatalf(
			"link-local v6 BFD BindInterface = %q, want enmwanbr0",
			v6LinkLocalBFD.GetTransport().GetBindInterface(),
		)
	}

	if bfdCfg := v6LinkLocalBFD.GetBfd(); bfdCfg == nil || !bfdCfg.GetEnabled() ||
		bfdCfg.GetDesiredMinimumTxInterval() != 200000 ||
		bfdCfg.GetRequiredMinimumReceive() != 250000 ||
		bfdCfg.GetDetectionMultiplier() != 3 {
		t.Fatalf("link-local v6 BFD config = %+v", bfdCfg)
	}

	v6LinkLocalNoBFD := fake.addPeerReqs[3].GetPeer()
	if got, want := v6LinkLocalNoBFD.GetConf().GetNeighborAddress(), "fe80::2"; got != want {
		t.Fatalf("link-local v6 without BFD addr = %q, want %q", got, want)
	}

	if v6LinkLocalNoBFD.GetTransport().GetBindInterface() != "enmwanbr0" {
		t.Fatalf(
			"link-local v6 without BFD BindInterface = %q, want enmwanbr0",
			v6LinkLocalNoBFD.GetTransport().GetBindInterface(),
		)
	}

	if v6LinkLocalNoBFD.GetBfd() != nil {
		t.Fatalf("link-local v6 without BFD set BFD: %+v", v6LinkLocalNoBFD.GetBfd())
	}
}

func TestDynamicPeerGroupBFDAndReload(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := bgp.Config{
		Enabled:                 true,
		ASN:                     65001,
		RouterID:                "10.250.250.3",
		KeepaliveSeconds:        10,
		HoldSeconds:             30,
		ListenPort:              179,
		LearnedRouteIface:       "enmwanbr0",
		DynamicNeighborPrefixes: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		DynamicBFD: &bfd.Timers{
			MinTxMillis: 100,
			MinRxMillis: 150,
			Multiplier:  3,
		},
		Neighbors: []bgp.NeighborConfig{
			{
				Address:   "10.250.250.1",
				Interface: "enmwanbr0",
				BFD: &bfd.Timers{
					MinTxMillis: 100,
					MinRxMillis: 100,
					Multiplier:  3,
				},
			},
		},
	}

	speaker := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speaker.newServer = func(*slog.Logger) bgpServerAPI { return fake }

	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if got, want := fake.startReq.GetGlobal().GetBindToDevice(), "enmwanbr0"; got != want {
		t.Fatalf("Global.BindToDevice = %q, want %q", got, want)
	}

	if len(fake.addPeerGroupReqs) != 1 {
		t.Fatalf("AddPeerGroup count = %d, want 1", len(fake.addPeerGroupReqs))
	}

	pgBFD := fake.addPeerGroupReqs[0].GetPeerGroup().GetBfd()
	if pgBFD == nil || !pgBFD.GetEnabled() ||
		pgBFD.GetPort() != bfdSingleHopPort ||
		pgBFD.GetDesiredMinimumTxInterval() != 100000 ||
		pgBFD.GetRequiredMinimumReceive() != 150000 ||
		pgBFD.GetDetectionMultiplier() != 3 {
		t.Fatalf("initial dynamic peer group BFD = %+v", pgBFD)
	}

	next := cfg
	next.DynamicBFD = &bfd.Timers{
		MinTxMillis: 250,
		MinRxMillis: 300,
		Multiplier:  5,
	}
	next.Neighbors = []bgp.NeighborConfig{
		{
			Address:   "10.250.250.1",
			Interface: "enmwanbr0",
			BFD: &bfd.Timers{
				MinTxMillis: 200,
				MinRxMillis: 200,
				Multiplier:  4,
			},
		},
	}

	if err := speaker.Reload(t.Context(), next); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if len(fake.updatePeerGroupReqs) != 1 {
		t.Fatalf("UpdatePeerGroup count = %d, want 1", len(fake.updatePeerGroupReqs))
	}

	updatedPGBFD := fake.updatePeerGroupReqs[0].GetPeerGroup().GetBfd()
	if updatedPGBFD == nil || !updatedPGBFD.GetEnabled() ||
		updatedPGBFD.GetDesiredMinimumTxInterval() != 250000 ||
		updatedPGBFD.GetRequiredMinimumReceive() != 300000 ||
		updatedPGBFD.GetDetectionMultiplier() != 5 {
		t.Fatalf("reloaded dynamic peer group BFD = %+v", updatedPGBFD)
	}

	if len(fake.updatePeerReqs) != 1 {
		t.Fatalf("UpdatePeer count = %d, want 1", len(fake.updatePeerReqs))
	}

	updatedPeerBFD := fake.updatePeerReqs[0].GetPeer().GetBfd()
	if updatedPeerBFD == nil || !updatedPeerBFD.GetEnabled() ||
		updatedPeerBFD.GetDesiredMinimumTxInterval() != 200000 ||
		updatedPeerBFD.GetRequiredMinimumReceive() != 200000 ||
		updatedPeerBFD.GetDetectionMultiplier() != 4 {
		t.Fatalf("reloaded static peer BFD = %+v", updatedPeerBFD)
	}
}

func TestPeerStatePublishesBFDAndAlertsOnDown(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	alerts := newBFDTestNotifier()
	cfg := bgp.Config{
		Enabled:  true,
		ASN:      65001,
		RouterID: "10.250.250.3",
	}

	speaker := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speaker.newServer = func(*slog.Logger) bgpServerAPI { return fake }
	speaker.SetAlerts(alerts)

	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	fake.setListPeers([]*apipb.Peer{
		{
			Conf: &apipb.PeerConf{NeighborAddress: "10.250.250.1"},
			Bfd:  &apipb.BfdPeerConfig{Enabled: true},
			State: &apipb.PeerState{
				NeighborAddress: "10.250.250.1",
				SessionState:    apipb.PeerState_SESSION_STATE_ESTABLISHED,
				BfdState: &apipb.BfdPeerState{
					SessionState: apipb.BfdSessionState_BFD_SESSION_STATE_DOWN,
				},
			},
		},
		{
			Conf: &apipb.PeerConf{NeighborAddress: "10.250.250.2"},
			State: &apipb.PeerState{
				NeighborAddress: "10.250.250.2",
				SessionState:    apipb.PeerState_SESSION_STATE_ESTABLISHED,
			},
		},
	})

	peers, err := speaker.Peers(t.Context())
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}

	if len(peers) != 2 {
		t.Fatalf("Peers len = %d, want 2", len(peers))
	}

	if !peers[0].BFDConfigured || peers[0].BFDState != "DOWN" {
		t.Fatalf(
			"peer 0 BFD = configured:%t state:%q, want configured:true state:DOWN",
			peers[0].BFDConfigured,
			peers[0].BFDState,
		)
	}

	if peers[1].BFDConfigured || peers[1].BFDState != "" {
		t.Fatalf(
			"peer 1 BFD = configured:%t state:%q, want configured:false state:\"\"",
			peers[1].BFDConfigured,
			peers[1].BFDState,
		)
	}

	if !alerts.Active(alertKindIBGPBFDDown, "10.250.250.1") {
		t.Fatal("expected ibgp_bfd_down alert to be active for 10.250.250.1")
	}

	if alerts.Active(alertKindIBGPBFDDown, "10.250.250.2") {
		t.Fatal("unexpected ibgp_bfd_down alert for peer without BFD")
	}

	fake.setListPeers([]*apipb.Peer{
		{
			Conf: &apipb.PeerConf{NeighborAddress: "10.250.250.1"},
			Bfd:  &apipb.BfdPeerConfig{Enabled: true},
			State: &apipb.PeerState{
				NeighborAddress: "10.250.250.1",
				SessionState:    apipb.PeerState_SESSION_STATE_ESTABLISHED,
				BfdState: &apipb.BfdPeerState{
					SessionState: apipb.BfdSessionState_BFD_SESSION_STATE_UP,
				},
			},
		},
	})

	peers, err = speaker.Peers(t.Context())
	if err != nil {
		t.Fatalf("Peers after recovery: %v", err)
	}

	if !peers[0].BFDConfigured || peers[0].BFDState != "UP" {
		t.Fatalf(
			"peer 0 BFD after recovery = configured:%t state:%q, want configured:true state:UP",
			peers[0].BFDConfigured,
			peers[0].BFDState,
		)
	}

	if alerts.Active(alertKindIBGPBFDDown, "10.250.250.1") {
		t.Fatal("expected ibgp_bfd_down alert to resolve when BFD state becomes UP")
	}
}

func TestSpeakerStopWaitsForStopBgpWithAllowGracefulRestart(t *testing.T) {
	t.Parallel()

	blockingFake := &blockingStopFakeBGPServer{
		fakeBGPServer: newFakeBGPServer(),
		stopEntered:   make(chan struct{}),
		releaseStop:   make(chan struct{}),
	}
	cfg := bgp.Config{
		Enabled:  true,
		ASN:      65001,
		RouterID: "10.250.250.3",
		GracefulRestart: bgp.GracefulRestartConfig{
			Enabled:             true,
			RestartTime:         30,
			NotificationEnabled: true,
		},
	}

	speaker := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speaker.newServer = func(*slog.Logger) bgpServerAPI { return blockingFake }

	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	stopDone := make(chan error, 1)
	go func() {
		stopDone <- speaker.Stop(t.Context())
	}()

	select {
	case <-blockingFake.stopEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("Speaker.Stop did not call StopBgp")
	}

	select {
	case err := <-stopDone:
		t.Fatalf("Speaker.Stop returned before StopBgp completed: %v", err)
	default:
	}

	close(blockingFake.releaseStop)

	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("Speaker.Stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Speaker.Stop did not return after StopBgp completed")
	}

	if blockingFake.stopReq == nil || !blockingFake.stopReq.GetAllowGracefulRestart() {
		t.Fatalf("StopBgpRequest = %+v, want AllowGracefulRestart=true", blockingFake.stopReq)
	}
}
