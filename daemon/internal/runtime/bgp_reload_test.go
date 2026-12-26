package runtime

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

type spyReloadService struct {
	name          string
	validateCalls int
	applyCalls    int
	validateErr   error
}

func (s *spyReloadService) Name() string { return s.name }

func (*spyReloadService) Start(context.Context, *App) error { return nil }

func (s *spyReloadService) ValidateReload(context.Context, *App, ReloadUpdate) error {
	s.validateCalls++

	return s.validateErr
}

func (s *spyReloadService) ApplyReload(context.Context, *App, ReloadUpdate) {
	s.applyCalls++
}

func (*spyReloadService) Stop(context.Context, *App) {}

type recordingAlerts struct {
	mu       sync.Mutex
	events   []notify.Event
	notified chan notify.Event
}

func newRecordingAlerts() *recordingAlerts {
	return &recordingAlerts{
		mu:       sync.Mutex{},
		events:   nil,
		notified: make(chan notify.Event, 4),
	}
}

func (r *recordingAlerts) Notify(_ context.Context, event notify.Event) {
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()

	select {
	case r.notified <- event:
	default:
	}
}

func (*recordingAlerts) Resolve(context.Context, string, string, string, ...slog.Attr) {}

func (r *recordingAlerts) Active(kind, key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, event := range r.events {
		if event.Kind == kind && event.Key == key {
			return true
		}
	}

	return false
}

func TestBGPServiceValidateReloadRejectsChanges(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	initial := &config.Config{
		BGP: config.BGPSection{
			Enabled:  true,
			ASN:      65001,
			RouterID: "192.0.2.1",
		},
	}
	svc := &BGPRunner{
		active:    initial.BGP,
		hasActive: true,
	}

	app := &App{cfg: initial}
	same := *initial
	if err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &same}); err != nil {
		t.Fatalf("unchanged BGP config rejected: %v", err)
	}

	changed := *initial
	changed.BGP.ASN = 65002
	err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &changed})
	if !errors.Is(err, errBGPRestart) {
		t.Fatalf("changed BGP ASN ValidateReload err = %v, want %v", err, errBGPRestart)
	}

	changedRouterID := *initial
	changedRouterID.BGP.RouterID = "192.0.2.2"
	if err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &changedRouterID}); !errors.Is(
		err,
		errBGPRestart,
	) {
		t.Fatalf("changed BGP RouterID ValidateReload err = %v, want %v", err, errBGPRestart)
	}

	changedPeers := *initial
	changedPeers.BGP.Neighbors = []config.BGPNeighbor{{Address: "10.0.0.2"}}
	changedPeers.BGP.DynamicNeighbors = []string{"10.10.0.0/24"}
	changedPeers.BGP.GracefulRestart = config.BGPGracefulRestart{
		Enabled:             true,
		RestartTime:         45,
		NotificationEnabled: true,
	}
	if err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &changedPeers}); err != nil {
		t.Fatalf("runtime peer/GR BGP reload rejected: %v", err)
	}

	invalidDynamic := *initial
	invalidDynamic.BGP.DynamicNeighbors = []string{"not-a-prefix"}
	if err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &invalidDynamic}); err == nil {
		t.Fatal("invalid dynamic neighbor prefix accepted by ValidateReload")
	}

	invalidDynamicBFD := *initial
	invalidDynamicBFD.BGP.DynamicBFD = &bfd.Timers{MinTxMillis: bfd.MaxIntervalMillis + 1}
	if err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &invalidDynamicBFD}); !errors.Is(
		err,
		bfd.ErrInterval,
	) {
		t.Fatalf("invalid dynamic_bfd ValidateReload err = %v, want %v", err, bfd.ErrInterval)
	}

	invalidPeerBFD := *initial
	invalidPeerBFD.BGP.Neighbors = []config.BGPNeighbor{
		{
			Address: "10.0.0.2",
			BFD:     &bfd.Timers{MinRxMillis: bfd.MaxIntervalMillis + 1},
		},
	}
	if err := svc.ValidateReload(ctx, app, ReloadUpdate{Applied: &invalidPeerBFD}); !errors.Is(
		err,
		bfd.ErrInterval,
	) {
		t.Fatalf("invalid neighbor BFD ValidateReload err = %v, want %v", err, bfd.ErrInterval)
	}

	svc.ApplyReload(ctx, app, ReloadUpdate{Applied: &changedPeers})
	if len(svc.active.Neighbors) != 1 || svc.active.Neighbors[0].Address != "10.0.0.2" {
		t.Fatalf("ApplyReload did not update active neighbors: %+v", svc.active.Neighbors)
	}

	if svc.active.GracefulRestart.RestartTime != 45 {
		t.Fatalf(
			"ApplyReload did not update active graceful restart time: got %d, want 45",
			svc.active.GracefulRestart.RestartTime,
		)
	}
}

func TestRejectedBGPReloadKeepsOldDocumentAndRaisesAlert(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	networkPath := filepath.Join(dir, "network.json")
	fixturePath := filepath.Join("..", "..", "yang", "instances", "network-min.json")
	doc, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(networkPath, doc, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := networkload.NewStore(networkPath, networkSchemaDirForTest(t))
	if err != nil {
		t.Fatal(err)
	}

	initialDoc := store.Current()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	alerts := newRecordingAlerts()
	initialConfig := config.Config{
		BGP: config.BGPSection{
			Enabled:  true,
			ASN:      65001,
			RouterID: "192.0.2.1",
		},
	}
	changedConfig := initialConfig
	changedConfig.BGP.ASN = 65002

	bgpSvc := &BGPRunner{
		active:    initialConfig.BGP,
		hasActive: true,
	}
	peerSvc := &spyReloadService{name: "spy"}
	app := &App{
		cfg:      &initialConfig,
		logger:   logger,
		services: []Service{peerSvc, bgpSvc},
	}

	reload := newDocumentReloader(
		store,
		changedConfig,
		daemonWANRole,
		RunOptions{NetworkPath: networkPath},
		kerneldp.New(),
		map[string]DataplaneFactory{
			dataplane.NameKernel: func(*networkload.Store) dataplane.Dataplane {
				return kerneldp.New()
			},
		},
		logger,
		nil,
		nil,
	)

	ctrl, err := controller.New(
		logger,
		controller.Config{
			Role:        daemonWANRole,
			Connections: nil,
			Dataplane:   kerneldp.New(),
			Notifier:    alerts,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	signals := make(chan os.Signal, 1)
	ctrl.SetReloadHandler(
		signals,
		func(reloadCtx context.Context) error {
			return reload(
				reloadCtx,
				func(checkCtx context.Context, update ReloadUpdate) error {
					return validateServiceReloads(checkCtx, app, update)
				},
				func(
					applied *config.Config,
					settings controller.ModuleConfigSet,
					rejected []networkjson.Rejection,
				) {
					update := ReloadUpdate{
						Applied:  applied,
						Settings: settings,
						Rejected: rejected,
					}

					for _, svc := range app.services {
						svc.ApplyReload(reloadCtx, app, update)
					}
				},
			)
		},
	)

	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(ctx)
	}()

	signals <- syscall.SIGHUP
	event := <-alerts.notified
	cancel()
	<-done

	if event.Kind != "network_reload" {
		t.Fatalf("alert kind = %q, want network_reload", event.Kind)
	}

	if store.Current() != initialDoc {
		t.Fatal("store.Current() changed after rejected reload")
	}

	if peerSvc.validateCalls != 1 {
		t.Fatalf("peerSvc.validateCalls = %d, want 1", peerSvc.validateCalls)
	}

	if peerSvc.applyCalls != 0 {
		t.Fatalf("peerSvc.applyCalls = %d, want 0", peerSvc.applyCalls)
	}
}
