package addresses

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

type stubLinkBackend struct{}

func (stubLinkBackend) LinkByIndex(int) (LinkInfo, error)   { return LinkInfo{}, nil }
func (stubLinkBackend) LinkByName(string) (LinkInfo, error) { return LinkInfo{}, nil }

func (stubLinkBackend) ListAddrs(
	context.Context,
	*slog.Logger,
	string,
) ([]netstate.CurrentAddr, error) {
	return nil, nil
}

func (stubLinkBackend) SubscribeAddrUpdates(
	context.Context,
) (<-chan netstate.AddrUpdate, <-chan error, func(), error) {
	return nil, nil, func() {}, nil
}

func (stubLinkBackend) ObserveLegacyLink(interfaceintent.Connection) (LinkInfo, error) {
	return LinkInfo{}, nil
}
func (stubLinkBackend) VerifyNPTLocalAddress(int, netip.Prefix) error { return nil }

func testAddressBackend() Backend {
	return Backend{
		LinkBackend: stubLinkBackend{},
		OpenStaticReconciler: func(string) (StaticReconciler, error) {
			return &stubStaticReconciler{}, nil
		},
		OpenLeaseStore: func(string) (LeaseStore, error) { return nil, nil },
		StartDHCPv4: func(context.Context, *slog.Logger, netstate.DHCPConfig) DHCPv4Client {
			return &stubDHCPv4Client{}
		},
		StartDHCPv6: func(
			context.Context,
			*slog.Logger,
			netstate.DHCPv6PDConfig,
		) (DHCPv6Client, error) {
			return &stubDHCPv6Client{}, nil
		},
	}
}

type stubStaticReconciler struct{}

func (*stubStaticReconciler) PruneRemoved(map[string]map[string]bool) error { return nil }
func (*stubStaticReconciler) ReconcileFamilyRoutesWithLifetimesRetaining(
	context.Context,
	interfaceintent.Connection,
	string,
	interfaceintent.Family,
	[]netstate.OwnedRoute,
	netstate.OwnedLinkResult,
	map[netip.Prefix]netstate.OwnedAddressLifetime,
	netstate.RecordedRetention,
) error {
	return nil
}

func (*stubStaticReconciler) EnsureNPTEdge(
	netstate.NPTEdgeRequest,
	int,
) (netstate.NPTEdgeRecord, error) {
	return netstate.NPTEdgeRecord{}, nil
}
func (*stubStaticReconciler) RecordedNPTEdges() []netstate.NPTEdgeRecord  { return nil }
func (*stubStaticReconciler) ReleaseNPTEdge(netstate.NPTEdgeRecord) error { return nil }
func (*stubStaticReconciler) EnsureTunnelEndpointRoute(
	context.Context,
	*slog.Logger,
	string,
	netstate.RouteSpec,
) error {
	return nil
}

func (*stubStaticReconciler) ReleaseTunnelEndpointRoutes(
	context.Context,
	*slog.Logger,
	map[string]bool,
) error {
	return nil
}

type stubDHCPv4Client struct{}

func (*stubDHCPv4Client) Events() <-chan netstate.LeaseInfo { return nil }
func (*stubDHCPv4Client) LastLease() netstate.LeaseInfo     { return netstate.LeaseInfo{} }
func (*stubDHCPv4Client) VerifyLease()                      {}

type stubDHCPv6Client struct{}

func (*stubDHCPv6Client) Events() <-chan struct{}           { return nil }
func (*stubDHCPv6Client) LastLease() netstate.DHCPv6PDLease { return netstate.DHCPv6PDLease{} }
func (*stubDHCPv6Client) RecoveryDone() <-chan struct{}     { return nil }
func (*stubDHCPv6Client) Wake()                             {}
func (*stubDHCPv6Client) DeclineAddress(netip.Addr) bool    { return false }

func TestAddressesInitRegistersOnLinkReadyAndHealthTransitionHooks(t *testing.T) {
	t.Parallel()

	const (
		connectionID = "isp-a"
		ifaceName    = "wan0"
	)

	cfg := Config{
		Connections: []interfaceintent.Connection{
			{ID: connectionID, Name: ifaceName, Owner: interfaceintent.OwnerMWAN},
		},
		StateFile: filepath.Join(t.TempDir(), "addresses.json"),
	}
	module, err := New(cfg, testAddressBackend())
	if err != nil {
		t.Fatal(err)
	}

	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuffer, nil))
	store := wanstate.New()
	onLinkReady := &controller.LinkReadyHandler{}

	module.sessions[connectionID] = &dhcpSession{
		ready:  netstate.OwnedLinkResult{Name: ifaceName},
		client: &stubDHCPv4Client{},
	}
	module.dhcpv6Sessions[connectionID] = &dhcpv6Session{
		ready:  netstate.OwnedLinkResult{Name: ifaceName},
		client: &stubDHCPv6Client{},
	}

	env := &controller.Env{
		Log:         logger,
		LiveState:   store,
		OnLinkReady: onLinkReady,
	}
	if err := module.Init(t.Context(), env); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// One symmetric OnLinkReady notification wakes both IPv4 and IPv6 clients.
	onLinkReady.Notify(ifaceName)
	if !strings.Contains(logBuffer.String(), "addresses: DHCPv6 link up") {
		t.Fatalf("OnLinkReady did not wake DHCPv6 session; logs:\n%s", logBuffer.String())
	}

	// Generic health transitions on wanstate.Store are filtered cleanly without
	// triggering DHCPv6 wakes or panicking on non-IPv4/non-unhealthy events.
	store.PublishHealthTransition(wanstate.HealthTransition{
		Iface:    ifaceName,
		Family:   "ipv6",
		Previous: wanstate.HealthHealthy,
		Current:  wanstate.HealthUnhealthy,
	})
	store.PublishHealthTransition(wanstate.HealthTransition{
		Iface:    ifaceName,
		Family:   "ipv4",
		Previous: wanstate.HealthHealthy,
		Current:  wanstate.HealthUnhealthy,
	})
}
