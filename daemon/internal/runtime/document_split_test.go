package runtime

// These tests verify the split between reading network.json and applying a
// validated document, including SIGHUP reload hash tracking and rollback on
// bad documents.
//
// Example:
//
//	Sending SIGHUP after writing malformed JSON to network.json keeps both
//	the previous in-memory config and its SHA-256 hash intact.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestReloadSplitUpdatesLoadedHashAndRollsBackOnBadDocument(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	networkPath := filepath.Join(dir, "network.json")
	fixturePath := filepath.Join("..", "..", "yang", "instances", "network-min.json")
	initialBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(networkPath, initialBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := networkload.NewStore(networkPath, networkSchemaDirForTest(t))
	if err != nil {
		t.Fatal(err)
	}

	initialSnap := store.Snapshot()
	wantInitialSum := sha256.Sum256(initialBytes)
	wantInitialHash := hex.EncodeToString(wantInitialSum[:])
	if initialSnap.Hash != wantInitialHash {
		t.Fatalf("initial hash = %q, want %q", initialSnap.Hash, wantInitialHash)
	}

	var receivedBaselineConfig *networkjson.Config
	previousBaselineFn := applyWANFirewallBaselineConfig
	applyWANFirewallBaselineConfig = func(_ context.Context, loaded *networkjson.Config) error {
		receivedBaselineConfig = loaded

		return nil
	}
	previousWriteFn := writeInterfaceConfig
	writeInterfaceConfig = func(
		_ context.Context,
		_ *slog.Logger,
		_ *networkjson.Config,
	) ([]networkjson.Rejection, error) {
		return nil, nil
	}
	t.Cleanup(func() {
		applyWANFirewallBaselineConfig = previousBaselineFn
		writeInterfaceConfig = previousWriteFn
	})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	alerts := newRecordingAlerts()
	baseConfig := config.Config{}
	dataplanes := map[string]DataplaneFactory{
		dataplane.NameKernel: func(*networkload.Store) dataplane.Dataplane {
			return kerneldp.New()
		},
	}

	liveState := wanstate.New()
	events, unsubscribe := liveState.SubscribeEvents()
	defer unsubscribe()

	ctrl, err := controller.New(
		logger,
		controller.Config{
			Role:        daemonWANRole,
			Connections: nil,
			Dataplane:   kerneldp.New(),
			Notifier:    alerts,
			LiveState:   liveState,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	reload := newDocumentReloader(
		store,
		baseConfig,
		daemonWANRole,
		RunOptions{NetworkPath: networkPath},
		kerneldp.New(),
		dataplanes,
		logger,
		ctrl,
		liveState,
	)

	updatedText := strings.Replace(
		string(initialBytes),
		`"probe-timeout": 2000`,
		`"probe-timeout": 3500`,
		1,
	)
	if updatedText == string(initialBytes) {
		updatedText = "// updated reload\n" + string(initialBytes)
	}

	updatedBytes := []byte(updatedText)
	wantUpdatedSum := sha256.Sum256(updatedBytes)
	wantUpdatedHash := hex.EncodeToString(wantUpdatedSum[:])

	var (
		candidate networkload.Snapshot
		published bool
	)

	step := 0
	stepDone := make(chan error, 1)
	signals := make(chan os.Signal, 1)
	ctrl.SetReloadHandler(
		signals,
		func(reloadCtx context.Context) error {
			step++
			if step == 1 {
				var readErr error
				candidate, readErr = readNetworkDocument(reloadCtx, store, logger)
				if readErr != nil {
					stepDone <- readErr

					return readErr
				}

				if store.CurrentHash() != wantInitialHash {
					stepDone <- errDataplaneMissing

					return errDataplaneMissing
				}

				// Remove file before apply to prove apply uses loaded config, not disk.
				if removeErr := os.Remove(networkPath); removeErr != nil {
					stepDone <- removeErr

					return removeErr
				}

				applyErr := applyNetworkDocument(
					reloadCtx,
					store,
					candidate,
					baseConfig,
					daemonWANRole,
					kerneldp.New(),
					dataplanes,
					logger,
					ctrl,
					liveState,
					nil,
					func(*config.Config, controller.ModuleConfigSet, []networkjson.Rejection) {
						published = true
					},
				)
				stepDone <- applyErr

				return applyErr
			}

			reloadErr := reload(
				reloadCtx,
				nil,
				func(*config.Config, controller.ModuleConfigSet, []networkjson.Rejection) {},
			)
			stepDone <- reloadErr

			return reloadErr
		},
	)

	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(ctx)
	}()

	// Step 1: valid SIGHUP using split read + apply.
	if err := os.WriteFile(networkPath, updatedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	signals <- syscall.SIGHUP
	if err := <-stepDone; err != nil {
		t.Fatalf("valid split reload failed: %v", err)
	}

	if !published {
		t.Fatal("applyNetworkDocument did not invoke publish callback")
	}

	if receivedBaselineConfig != candidate.Config {
		t.Fatal("applyWANFirewallBaselineConfig did not receive the loaded *networkjson.Config")
	}

	if store.CurrentHash() != wantUpdatedHash {
		t.Fatalf(
			"after valid apply CurrentHash() = %q, want %q",
			store.CurrentHash(),
			wantUpdatedHash,
		)
	}

	var configEvent wanstate.Event
	select {
	case configEvent = <-events:
	default:
		t.Fatal("applyNetworkDocument did not publish a config_changed event")
	}

	if configEvent.Kind != wanstate.EventConfigChanged || configEvent.ConfigChange == nil ||
		configEvent.ConfigChange.OldHash != wantInitialHash ||
		configEvent.ConfigChange.NewHash != wantUpdatedHash {
		t.Fatalf(
			"config_changed event = %+v, want %q -> %q",
			configEvent,
			wantInitialHash,
			wantUpdatedHash,
		)
	}

	beforeBadConfig := store.Current()

	// Drain any reload-field notifications produced by the valid reload in step 1.
	for len(alerts.notified) > 0 {
		<-alerts.notified
	}

	// Step 2: invalid network.json on SIGHUP keeps both old config and old hash.
	if err := os.WriteFile(networkPath, []byte("{invalid"), 0o600); err != nil {
		t.Fatal(err)
	}

	signals <- syscall.SIGHUP
	if err := <-stepDone; err == nil {
		t.Fatal("bad SIGHUP reload unexpectedly succeeded")
	}

	var event notify.Event

	for {
		event = <-alerts.notified
		if event.Kind == "network_reload" {
			break
		}
	}

	cancel()
	<-done

	if store.Current() != beforeBadConfig {
		t.Fatal("bad SIGHUP reload replaced active config")
	}

	if store.CurrentHash() != wantUpdatedHash {
		t.Fatalf(
			"bad SIGHUP reload changed hash to %q, want %q",
			store.CurrentHash(),
			wantUpdatedHash,
		)
	}
}
