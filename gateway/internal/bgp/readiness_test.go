package bgp

// Readiness peering tests verify that a BGP speaker with RequireReady defers
// GoBGP startup and peer registration until forwarding readiness resolves, and
// installs routes in the global RIB before adding peers.
//
// Example:
//
//	ReconcileReadiness(StatusReady, StatusNotDetermined) calls StartBgp, AddPath IPv4, AddPeer IPv4

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"
	"goodkind.io/mwan/gateway/internal/forwardingready"
)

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

func (r *recordingBGPServer) AddPeerGroup(_ context.Context, _ *apipb.AddPeerGroupRequest) error {
	r.record("AddPeerGroup")

	return nil
}

func (r *recordingBGPServer) AddDynamicNeighbor(
	_ context.Context,
	_ *apipb.AddDynamicNeighborRequest,
) error {
	r.record("AddDynamicNeighbor")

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

func newRecordingSpeaker(cfg Config, rec *recordingBGPServer) *Speaker {
	speaker := New(cfg, discardLogger())
	speaker.newServer = func(_ *slog.Logger) bgpServerAPI { return rec }

	return speaker
}

func readinessTestConfig() Config {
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
	undetermined := forwardingready.StatusNotDetermined

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := speaker.ReconcileReadiness(ctx, undetermined, undetermined); err != nil {
		t.Fatalf("ReconcileReadiness undetermined: %v", err)
	}

	if events := rec.snapshot(); len(events) != 0 {
		t.Fatalf("events while undetermined = %v, want empty", events)
	}

	status := speaker.Status(ctx)
	if status.Announcing || status.AnnouncingV4 || status.AnnouncingV6 || len(status.Peers) != 0 {
		t.Fatalf("Status while undetermined = %+v", status)
	}

	if err := speaker.Stop(); err != nil {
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
	ready := forwardingready.StatusReady
	undetermined := forwardingready.StatusNotDetermined

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := speaker.ReconcileReadiness(ctx, ready, undetermined); err != nil {
		t.Fatalf("ReconcileReadiness IPv4 ready: %v", err)
	}

	wantV4 := []string{"StartBgp", "WatchEvent", "AddPath:ipv4", "AddPeer:ipv4"}
	if got := rec.snapshot(); !slices.Equal(got, wantV4) {
		t.Fatalf("events after IPv4 ready = %v, want %v", got, wantV4)
	}

	if err := speaker.ReconcileReadiness(ctx, ready, ready); err != nil {
		t.Fatalf("ReconcileReadiness IPv6 ready: %v", err)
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
	notReady := forwardingready.StatusNotReady

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := speaker.ReconcileReadiness(ctx, notReady, notReady); err != nil {
		t.Fatalf("ReconcileReadiness not ready: %v", err)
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
