package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/config"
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
