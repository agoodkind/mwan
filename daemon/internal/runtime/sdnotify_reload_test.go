package runtime

// Unit tests for systemd Type=notify-reload signaling around SIGHUP reloads.
//
// Each test injects a recording sdNotify callback on App so reload signaling
// can be verified without a live systemd NOTIFY_SOCKET.
//
// Example:
//
//	A SIGHUP reload records "RELOADING=1\nMONOTONIC_USEC=<us>", runs reload,
//	and then records "READY=1" even when reload returns an error.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"

	"goodkind.io/mwan/daemon/internal/controller"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
)

func assertReloadingNotification(t *testing.T, state string) {
	t.Helper()

	prefix := systemddaemon.SdNotifyReloading + "\nMONOTONIC_USEC="
	if !strings.HasPrefix(state, prefix) {
		t.Fatalf("reloading notification = %q, want prefix %q", state, prefix)
	}

	rawUsec := strings.TrimPrefix(state, prefix)
	usec, err := strconv.ParseInt(rawUsec, 10, 64)
	if err != nil {
		t.Fatalf("MONOTONIC_USEC value %q is not an integer: %v", rawUsec, err)
	}

	if runtime.GOOS == "linux" && usec <= 0 {
		t.Fatalf("MONOTONIC_USEC on Linux = %d, want positive monotonic timestamp", usec)
	}
}

func TestRunDaemonReloadNotifiesSystemd(t *testing.T) {
	t.Parallel()

	errReloadFailed := errors.New("reload failed")

	tests := []struct {
		name      string
		reloadErr error
	}{
		{
			name:      "success",
			reloadErr: nil,
		},
		{
			name:      "error still sends READY",
			reloadErr: errReloadFailed,
		},
	}

	for _, testCase := range tests {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				var events []string
				app := &App{
					role:   daemonWANRole,
					logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
					sdNotify: func(unsetEnvironment bool, state string) (bool, error) {
						if unsetEnvironment {
							t.Error("sdNotify unsetEnvironment = true, want false")
						}

						events = append(events, state)

						return true, nil
					},
					reload: func(context.Context, checkReload, publishReload) error {
						events = append(events, "reload")

						return testCase.reloadErr
					},
				}

				err := runDaemonReload(t.Context(), t.Context(), app)
				if !errors.Is(err, testCase.reloadErr) {
					t.Fatalf("runDaemonReload err = %v, want %v", err, testCase.reloadErr)
				}

				if len(events) != 3 {
					t.Fatalf("events = %q, want 3 entries [RELOADING, reload, READY]", events)
				}

				assertReloadingNotification(t, events[0])

				if events[1] != "reload" {
					t.Fatalf("events[1] = %q, want %q", events[1], "reload")
				}

				if events[2] != systemddaemon.SdNotifyReady {
					t.Fatalf("events[2] = %q, want %q", events[2], systemddaemon.SdNotifyReady)
				}
			},
		)
	}
}

func TestRunDaemonReloadSkipsNotifyForNonWANRole(t *testing.T) {
	t.Parallel()

	var notifyCalls int
	var reloadCalls int
	app := &App{
		role:   "lan",
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		sdNotify: func(bool, string) (bool, error) {
			notifyCalls++

			return true, nil
		},
		reload: func(context.Context, checkReload, publishReload) error {
			reloadCalls++

			return nil
		},
	}

	if err := runDaemonReload(t.Context(), t.Context(), app); err != nil {
		t.Fatalf("runDaemonReload returned unexpected error: %v", err)
	}

	if notifyCalls != 0 {
		t.Fatalf("sdNotify calls = %d, want 0 for non-wan role", notifyCalls)
	}

	if reloadCalls != 1 {
		t.Fatalf("reload calls = %d, want 1", reloadCalls)
	}
}

func TestControllerRunnerSIGHUPNotifiesReloadSequence(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl, err := controller.New(
		logger,
		controller.Config{
			Role:        daemonWANRole,
			Connections: nil,
			Dataplane:   kerneldp.New(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu     sync.Mutex
		events []string
	)
	notifyReady := make(chan struct{}, 4)

	signals := make(chan os.Signal, 1)
	reloadErrs := []error{nil, errors.New("simulated reload failure")}
	reloadIndex := 0

	app := &App{
		role:    daemonWANRole,
		logger:  logger,
		ctrl:    ctrl,
		signals: signals,
		sdNotify: func(_ bool, state string) (bool, error) {
			mu.Lock()
			events = append(events, state)
			mu.Unlock()

			if state == systemddaemon.SdNotifyReady {
				notifyReady <- struct{}{}
			}

			return true, nil
		},
		reload: func(context.Context, checkReload, publishReload) error {
			mu.Lock()
			events = append(events, "reload")
			currentErr := reloadErrs[reloadIndex]
			reloadIndex++
			mu.Unlock()

			return currentErr
		},
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- ControllerService().Run(ctx, app)
	}()

	// Wait for initial READY=1 after startup.
	<-notifyReady

	// Trigger a successful SIGHUP reload and wait for READY=1.
	signals <- syscall.SIGHUP
	<-notifyReady

	// Trigger a failing SIGHUP reload and wait for READY=1.
	signals <- syscall.SIGHUP
	<-notifyReady

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("ControllerRunner.Run returned unexpected error: %v", err)
	}

	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()

	if len(got) != 7 {
		t.Fatalf("events = %q, want 7 entries", got)
	}

	if got[0] != systemddaemon.SdNotifyReady {
		t.Fatalf("startup event = %q, want %q", got[0], systemddaemon.SdNotifyReady)
	}

	assertReloadingNotification(t, got[1])
	if got[2] != "reload" || got[3] != systemddaemon.SdNotifyReady {
		t.Fatalf("first reload sequence = %q, want [reload, READY=1]", got[2:4])
	}

	assertReloadingNotification(t, got[4])
	if got[5] != "reload" || got[6] != systemddaemon.SdNotifyReady {
		t.Fatalf("second reload sequence = %q, want [reload, READY=1]", got[5:7])
	}
}
