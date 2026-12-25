package restconf

import (
	"context"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/health"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

type fakeSysrepoPublisher struct {
	mu           sync.Mutex
	replaced     []yangpub.Item
	ownedModules []string
	providers    map[string]yangpub.ProviderFunc
	ready        chan struct{}
}

func newFakeSysrepoPublisher() *fakeSysrepoPublisher {
	return &fakeSysrepoPublisher{
		providers: map[string]yangpub.ProviderFunc{},
		ready:     make(chan struct{}),
	}
}

func (f *fakeSysrepoPublisher) SendNotification(
	context.Context,
	string,
	[]yangpub.Item,
) error {
	return nil
}

func (f *fakeSysrepoPublisher) SubscribeNotifications(
	context.Context,
	string,
	yangpub.NotificationFunc,
) error {
	return nil
}

func (f *fakeSysrepoPublisher) InstallModules(
	context.Context,
	[]yangpub.Model,
	string,
) ([]yangpub.ModuleChange, error) {
	return nil, nil
}

func (f *fakeSysrepoPublisher) ImportConfig(
	context.Context,
	yangpub.Datastore,
	string,
	[]byte,
) error {
	return nil
}

func (f *fakeSysrepoPublisher) ConfigMatches(
	context.Context,
	yangpub.Datastore,
	string,
	[]byte,
) (bool, error) {
	return true, nil
}

func (f *fakeSysrepoPublisher) ExportJSON(
	context.Context,
	yangpub.Datastore,
	string,
) (string, bool, error) {
	return "", false, nil
}

func (f *fakeSysrepoPublisher) GetItem(
	context.Context,
	yangpub.Datastore,
	string,
) (string, bool, error) {
	return "", false, nil
}

func (f *fakeSysrepoPublisher) SetItems(
	context.Context,
	yangpub.Datastore,
	[]yangpub.Item,
) error {
	return nil
}

func (f *fakeSysrepoPublisher) ReplaceItems(
	_ context.Context,
	_ yangpub.Datastore,
	_ []string,
	items []yangpub.Item,
) error {
	f.mu.Lock()
	f.replaced = append([]yangpub.Item(nil), items...)
	f.mu.Unlock()

	return nil
}

func (f *fakeSysrepoPublisher) DeleteItem(context.Context, yangpub.Datastore, string) error {
	return nil
}

func (f *fakeSysrepoPublisher) RegisterProvider(
	_ context.Context,
	_ string,
	xpath string,
	fn yangpub.ProviderFunc,
) error {
	f.mu.Lock()
	f.providers[xpath] = fn
	if xpath == cardMetricsBasePath {
		select {
		case <-f.ready:
		default:
			close(f.ready)
		}
	}

	f.mu.Unlock()

	return nil
}

func (f *fakeSysrepoPublisher) OwnModule(_ context.Context, module string) error {
	f.mu.Lock()
	f.ownedModules = append(f.ownedModules, module)
	f.mu.Unlock()

	return nil
}

func (f *fakeSysrepoPublisher) Close() error { return nil }

func ovsGatewayFixture() (*config.Config, controller.ModuleConfigSet) {
	cfg := &config.Config{
		Wanconfig: config.WanconfigSection{Publish: true},
	}
	cfg.Daemon.OVSDataplane = true
	cfg.Daemon.Connections = []interfaceintent.Connection{
		{
			ID:    connectionid.ID("eninternal0"),
			Name:  "eninternal0",
			Type:  "iana-if-type:other",
			Roles: interfaceintent.RoleInternal,
			Owner: interfaceintent.OwnerExternal,
		},
		{
			ID:    connectionid.ID("isp1"),
			Name:  "enwan0",
			Type:  "iana-if-type:other",
			Roles: interfaceintent.RoleProvider,
			Owner: interfaceintent.OwnerExternal,
		},
	}
	cfg.Daemon.WAN = map[string]config.DaemonWANEntry{
		"isp1": {
			ProviderName: "isp1",
			Iface:        "enwan0",
		},
	}

	healthCfg := health.Config{
		Timeout: 2 * time.Second,
		WANs: []health.WAN{
			{
				WANRef: controller.WANRef{
					ID:    connectionid.ID("isp1"),
					Name:  "isp1",
					Iface: "enwan0",
				},
			},
		},
	}

	moduleConfigs := controller.ModuleConfigSet{
		"ovs": ovs.Loader(func() (ovsconfig.Config, error) {
			return ovsconfig.Config{}, nil
		}),
		"health": healthCfg,
	}

	return cfg, moduleConfigs
}

func TestGatewayFromModuleConfigs_ProjectsOVSGatewayWithoutWANRoutes(t *testing.T) {
	t.Parallel()

	cfg, moduleConfigs := ovsGatewayFixture()

	gateway, ok, err := GatewayFromModuleConfigs(cfg, moduleConfigs)
	if err != nil {
		t.Fatalf("GatewayFromModuleConfigs: %v", err)
	}

	if !ok {
		t.Fatal("ok = false, want true for OVS gateway without wan.routes")
	}

	if !gateway.OVSDataplane {
		t.Fatal("OVSDataplane = false, want true")
	}

	if len(gateway.Members) != 1 || gateway.Members[0].Name != "isp1" ||
		gateway.Members[0].Iface != "enwan0" || gateway.Members[0].ProbePolicy != "isp1" {
		t.Fatalf("gateway members = %+v", gateway.Members)
	}

	if _, err := wanconfig.ConfigItems(gateway); err != nil {
		t.Fatalf("wanconfig.ConfigItems(ovs gateway): %v", err)
	}
}

func TestOVSSurface_PublishesLiveStateAndCardMetricsWithoutWANRoutes(t *testing.T) {
	t.Parallel()

	cfg, moduleConfigs := ovsGatewayFixture()
	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{
		"isp1": {
			Verdict: wanstate.HealthHealthy,
			V4:      wanstate.ProbePass,
			V6:      wanstate.ProbePass,
		},
	})
	var snap cardmetrics.Snapshot
	snap.Bridge = "br-wan"
	snap.IntervalMillis = 1000
	snap.Summary.OVSPID = cardmetrics.Measured(uint32(777))
	store.SetCardMetrics(&snap)

	// StartSurface must not abort with "no wan config to publish" for an OVS gateway.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := StartSurface(ctx, quietLogger(), cfg, moduleConfigs, nil, store, nil)
	if started == nil {
		t.Fatal("StartSurface returned nil for OVS gateway with Publish=true")
	}

	started.Close()

	// Verify initializePublished registers all live-state and card-metrics providers.
	gateway, ok, err := GatewayFromModuleConfigs(cfg, moduleConfigs)
	if err != nil || !ok {
		t.Fatalf("GatewayFromModuleConfigs: ok=%v err=%v", ok, err)
	}

	pub := newFakeSysrepoPublisher()
	notifier := NewSurfaceNotifier(quietLogger(), gateway)
	surface := &Surface{
		store: store,
		log:   quietLogger(),
	}

	pubCtx, pubCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		surface.initializePublished(pubCtx, pub, gateway, nil, notifier)
	}()

	select {
	case <-pub.ready:
	case <-time.After(2 * time.Second):
		pubCancel()
		t.Fatal("timed out waiting for card-metrics provider registration")
	}

	pub.mu.Lock()
	ifaceProvider := pub.providers["/ietf-interfaces:interfaces"]
	natProvider := pub.providers["/ietf-nat:nat"]
	obsProvider := pub.providers["/goodkind-mwan-steering:daemon/observation"]
	cardProvider := pub.providers[cardMetricsBasePath]
	replacedCount := len(pub.replaced)
	pub.mu.Unlock()

	if replacedCount == 0 {
		t.Fatal("ReplaceItems was not called with OVS gateway config items")
	}

	if ifaceProvider == nil || natProvider == nil || obsProvider == nil || cardProvider == nil {
		t.Fatalf(
			"missing registered providers: iface=%v nat=%v obs=%v card=%v",
			ifaceProvider != nil,
			natProvider != nil,
			obsProvider != nil,
			cardProvider != nil,
		)
	}

	ifaceItems, err := ifaceProvider(pubCtx, "/ietf-interfaces:interfaces")
	if err != nil {
		t.Fatalf("interfaces provider: %v", err)
	}

	foundHealth := false

	for _, item := range ifaceItems {
		if item.Path == "/ietf-interfaces:interfaces/interface[name='enwan0']/goodkind-mwan-steering:steering/state/health" &&
			item.Value == "healthy" {
			foundHealth = true
		}
	}

	if !foundHealth {
		t.Fatalf("interfaces provider missing isp1 health item: %+v", ifaceItems)
	}

	cardItems, err := cardProvider(pubCtx, cardMetricsBasePath)
	if err != nil {
		t.Fatalf("card-metrics provider: %v", err)
	}

	foundBridge := false

	for _, item := range cardItems {
		if item.Path == cardMetricsBasePath+"/bridge" && item.Value == "br-wan" {
			foundBridge = true
		}
	}

	if !foundBridge {
		t.Fatalf("card-metrics provider missing bridge=br-wan: %+v", cardItems)
	}

	pubCancel()
	<-done
}
