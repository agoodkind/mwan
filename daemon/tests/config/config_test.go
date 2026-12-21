package config_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/notify"
)

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(configPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	return configPath
}

func TestLoadPathReadsAPISocketAndTCPSettings(t *testing.T) {
	configPath := writeConfig(
		t,
		"[api]\nsocket_path = \"/run/mwan/daemon.sock\"\ntcp_addr = \"127.0.0.1:50052\"\n",
	)
	cfg, err := config.LoadPath(configPath)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.API.SocketPath != "/run/mwan/daemon.sock" ||
		cfg.API.TCPAddr != "127.0.0.1:50052" {
		t.Fatalf("api settings = %+v", cfg.API)
	}
}

func TestLoadPathUsesDefaultAPISocket(t *testing.T) {
	cfg, err := config.LoadPath(writeConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.API.SocketPath != "/run/mwan-daemon.sock" {
		t.Fatalf("api socket path = %q, want /run/mwan-daemon.sock", cfg.API.SocketPath)
	}

	if cfg.API.LogFile != "" {
		t.Fatalf("api log file = %q, want empty", cfg.API.LogFile)
	}
}

func TestLoadPathUsesEmailDefaults(t *testing.T) {
	t.Setenv("SMTP2GO_API_KEY", "")
	cfg, err := config.LoadPath(writeConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}

	want := config.EmailConfig{MinLevel: "ERROR", Cooldown: "5m"}
	if cfg.Email != want {
		t.Fatalf("email settings = %+v, want %+v", cfg.Email, want)
	}
}

func TestLoadPathOverridesEmailAPIKeyFromEnvironment(t *testing.T) {
	t.Setenv("SMTP2GO_API_KEY", " key-from-environment ")
	cfg, err := config.LoadPath(writeConfig(t, "[email]\nsmtp2go_api_key = \"file-key\"\n"))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Email.SMTP2GOAPIKey != "key-from-environment" {
		t.Fatalf("email API key = %q", cfg.Email.SMTP2GOAPIKey)
	}
}

func TestLoadPathNetworkdTimeout(t *testing.T) {
	for _, test := range []struct {
		name      string
		text      string
		want      time.Duration
		wantError string
	}{
		{"default", "", 60 * time.Second, ""},
		{"configured", "[daemon]\nnetworkd_timeout_seconds = 17\n", 17 * time.Second, ""},
		{"zero", "[daemon]\nnetworkd_timeout_seconds = 0\n", 0, "must be greater than zero"},
		{"negative", "[daemon]\nnetworkd_timeout_seconds = -1\n", 0, "must be greater than zero"},
		{
			"maximum duration",
			"[daemon]\nnetworkd_timeout_seconds = 9223372036\n",
			9223372036 * time.Second,
			"",
		},
		{
			"duration overflow",
			"[daemon]\nnetworkd_timeout_seconds = 9223372037\n",
			0,
			"must not exceed 9223372036",
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				cfg, err := config.LoadPath(writeConfig(t, test.text))
				if test.wantError != "" {
					if err == nil ||
						!strings.Contains(
							err.Error(),
							"[daemon] networkd_timeout_seconds "+test.wantError,
						) {
						t.Fatalf("LoadPath error = %v", err)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}

				if actual := cfg.Daemon.NetworkdTimeout(); actual != test.want {
					t.Fatalf("networkd timeout = %s, want %s", actual, test.want)
				}
			},
		)
	}
}

const (
	globalKind   = "check-failed"
	overrideKind = "service-unavailable"
)

type emitCounter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (c *emitCounter) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (c *emitCounter) Handle(_ context.Context, record slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[record.Message]++

	return nil
}

func (c *emitCounter) WithAttrs(_ []slog.Attr) slog.Handler { return c }
func (c *emitCounter) WithGroup(_ string) slog.Handler      { return c }

func (c *emitCounter) count(message string) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.counts[message]
}

func TestNotifyConfigRepeatCadence(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{
			name: "notify section",
			text: "[notify]\nrepeat_every = \"30m\"\n\n[notify.per_kind]\nservice-unavailable = \"2h\"\n",
		},
		{
			name: "daemon alerts fallback",
			text: "[daemon.alerts]\nrepeat_every = \"30m\"\n\n[daemon.alerts.per_module]\nservice-unavailable = \"2h\"\n",
		},
		{
			name: "notify section over daemon alerts",
			text: "[notify]\nrepeat_every = \"30m\"\n\n[notify.per_kind]\nservice-unavailable = \"2h\"\n\n" +
				"[daemon.alerts]\nrepeat_every = \"1m\"\n\n[daemon.alerts.per_module]\nservice-unavailable = \"1m\"\n",
		},
	}
	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				configPath := filepath.Join(t.TempDir(), "config.toml")
				if err := os.WriteFile(configPath, []byte(tc.text), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}

				t.Setenv("MWAN_CONFIG", configPath)

				cfg, err := config.LoadPath("")
				if err != nil {
					t.Fatalf("Load: %v", err)
				}

				counter := &emitCounter{mu: sync.Mutex{}, counts: map[string]int{}}
				manager, err := notify.New(
					notify.EmailConfig{},
					cfg.NotifyConfig(),
					slog.New(counter),
					"mwan-test",
				)
				if err != nil {
					t.Fatalf("create notifier: %v", err)
				}

				start := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)
				send := func(kind string, offset time.Duration) {
					manager.Notify(
						context.Background(),
						notify.Event{
							Now:        start.Add(offset),
							Level:      slog.LevelWarn,
							Kind:       kind,
							Key:        "peer1",
							Message:    kind,
							Fields:     nil,
							IsRecovery: false,
						},
					)
				}

				send(globalKind, 0)
				send(globalKind, 29*time.Minute)
				if got := counter.count(globalKind); got != 1 {
					t.Fatalf("global log count before 30m: %d", got)
				}

				send(globalKind, 30*time.Minute)
				if got := counter.count(globalKind); got != 2 {
					t.Fatalf("global log count at 30m: %d", got)
				}

				send(overrideKind, 0)
				send(overrideKind, 30*time.Minute)
				send(overrideKind, 119*time.Minute)
				if got := counter.count(overrideKind); got != 1 {
					t.Fatalf("override log count before 2h: %d", got)
				}

				send(overrideKind, 2*time.Hour)
				if got := counter.count(overrideKind); got != 2 {
					t.Fatalf("override log count at 2h: %d", got)
				}
			},
		)
	}
}
