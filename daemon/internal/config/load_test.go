package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/bfd"
)

func TestValidateBGPDynamicNeighbors(t *testing.T) {
	valid := minimalBGPSection()
	valid.DynamicNeighbors = []string{"10.250.250.0/29", "3d06:bad:b01:fe::/64"}
	valid.LearnedRouteIface = "enmwanbr0"
	if err := validateBGPDynamicConfig(&valid); err != nil {
		t.Fatalf("dynamic CIDR prefixes must pass validation: %v", err)
	}

	invalid := minimalBGPSection()
	invalid.DynamicNeighbors = []string{"not-a-prefix"}
	if err := validateBGPDynamicConfig(&invalid); err == nil {
		t.Fatal("non-CIDR dynamic neighbor must fail validation")
	}
}

func TestValidateBGPRequiresLearnedRouteIfaceForDynamicNeighbors(t *testing.T) {
	missingIface := minimalBGPSection()
	missingIface.DynamicNeighbors = []string{"10.250.250.0/29"}
	if err := validateBGPDynamicConfig(&missingIface); err == nil {
		t.Fatal("dynamic neighbors without learned_route_iface must fail validation")
	}
}

func TestValidateBGPDynamicNeighborsRejectsDefaultRoutes(t *testing.T) {
	testCases := []struct {
		name   string
		prefix string
	}{
		{name: "IPv4", prefix: "0.0.0.0/0"},
		{name: "IPv6", prefix: "::/0"},
	}
	for _, testCase := range testCases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				invalid := minimalBGPSection()
				invalid.DynamicNeighbors = []string{testCase.prefix}
				invalid.LearnedRouteIface = "enmwanbr0"
				err := validateBGPDynamicConfig(&invalid)
				if err == nil {
					t.Fatal("default-route dynamic neighbor must fail validation")
				}

				if !strings.Contains(err.Error(), "must not be a default route") {
					t.Fatalf("validation error = %q, want default-route rejection", err)
				}
			},
		)
	}
}

func TestLoadRequiresLearnedRouteIfaceForDynamicNeighbors(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.toml")
	configText := "[bgp]\ndynamic_neighbors = [\"10.250.250.0/29\"]\n"
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("MWAN_CONFIG", configPath)

	_, err := LoadPath("")
	if err == nil {
		t.Fatal("Load succeeded without learned_route_iface")
	}

	if !strings.Contains(err.Error(), "learned_route_iface is required") {
		t.Fatalf("Load error = %q, want learned_route_iface requirement", err)
	}
}

func minimalBGPSection() BGPSection {
	return BGPSection{
		ASN:              4200000001,
		RouterID:         "10.250.250.3",
		KeepaliveSeconds: 10,
		HoldSeconds:      30,
		ListenPort:       179,
		Announce: BGPAnnounce{
			IPv6: []string{"::/0"},
		},
	}
}

func TestLoadHealthMaxStateAge(t *testing.T) {
	cases := []struct {
		name        string
		text        string
		wantAge     time.Duration
		wantPresent bool
		wantFail    bool
	}{
		{
			name:        "a duration",
			text:        "[daemon.modules.health]\nmax_state_age = \"90s\"\n",
			wantAge:     90 * time.Second,
			wantPresent: true,
			wantFail:    false,
		},
		{
			name:        "the setting is absent",
			text:        "[daemon.modules.health]\n",
			wantAge:     0,
			wantPresent: false,
			wantFail:    false,
		},
		{
			name:        "no health section",
			text:        "",
			wantAge:     0,
			wantPresent: false,
			wantFail:    false,
		},
		{
			name:        "a malformed duration",
			text:        "[daemon.modules.health]\nmax_state_age = \"soon\"\n",
			wantAge:     0,
			wantPresent: false,
			wantFail:    true,
		},
		{
			name:        "a zero duration",
			text:        "[daemon.modules.health]\nmax_state_age = \"0s\"\n",
			wantAge:     0,
			wantPresent: false,
			wantFail:    true,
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

				cfg, err := LoadPath("")

				if tc.wantFail {
					if err == nil {
						t.Fatalf("Load accepted %q", tc.text)
					}

					return
				}

				if err != nil {
					t.Fatalf("Load: %v", err)
				}

				if cfg.Daemon.Modules.Health == nil {
					if tc.wantPresent {
						t.Fatal("health section did not load")
					}

					return
				}

				gotAge, gotPresent, parseErr := cfg.Daemon.Modules.Health.ParseMaxStateAge()
				if parseErr != nil {
					t.Fatalf("ParseMaxStateAge: %v", parseErr)
				}

				if gotAge != tc.wantAge || gotPresent != tc.wantPresent {
					t.Fatalf(
						"max_state_age = %s present %t, want %s present %t",
						gotAge,
						gotPresent,
						tc.wantAge,
						tc.wantPresent,
					)
				}
			},
		)
	}
}

func TestLoadBGPBFDConfigAndValidation(t *testing.T) {
	t.Run(
		"loads static neighbor BFD, interface, and dynamic_bfd",
		func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.toml")
			configText := `
[bgp]
enabled = true
asn = 65001
router_id = "10.250.250.3"
learned_route_iface = "enmwanbr0"
dynamic_neighbors = ["10.250.250.0/29"]

[bgp.dynamic_bfd]
min_tx_millis = 150
min_rx_millis = 200
multiplier = 4

[[bgp.neighbors]]
address = "10.250.250.1"
interface = "enmwanbr0"
[bgp.neighbors.bfd]
min_tx_millis = 100
min_rx_millis = 300
multiplier = 3

[[bgp.neighbors_v6]]
address = "fe80::1"
interface = "enmwanbr0"
[bgp.neighbors_v6.bfd]
min_tx_millis = 250
min_rx_millis = 250
multiplier = 5
`
			if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg, err := LoadPath(configPath)
			if err != nil {
				t.Fatalf("LoadPath: %v", err)
			}

			wantDyn := bfd.Timers{MinTxMillis: 150, MinRxMillis: 200, Multiplier: 4}
			if cfg.BGP.DynamicBFD == nil || *cfg.BGP.DynamicBFD != wantDyn {
				t.Fatalf("DynamicBFD = %+v, want %+v", cfg.BGP.DynamicBFD, wantDyn)
			}

			if len(cfg.BGP.Neighbors) != 1 {
				t.Fatalf("Neighbors len = %d, want 1", len(cfg.BGP.Neighbors))
			}

			wantV4 := bfd.Timers{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 3}
			if cfg.BGP.Neighbors[0].Interface != "enmwanbr0" ||
				cfg.BGP.Neighbors[0].BFD == nil ||
				*cfg.BGP.Neighbors[0].BFD != wantV4 {
				t.Fatalf(
					"Neighbors[0] = %+v, want iface enmwanbr0 and %+v",
					cfg.BGP.Neighbors[0],
					wantV4,
				)
			}

			if len(cfg.BGP.NeighborsV6) != 1 {
				t.Fatalf("NeighborsV6 len = %d, want 1", len(cfg.BGP.NeighborsV6))
			}

			wantV6 := bfd.Timers{MinTxMillis: 250, MinRxMillis: 250, Multiplier: 5}
			if cfg.BGP.NeighborsV6[0].Address != "fe80::1" ||
				cfg.BGP.NeighborsV6[0].Interface != "enmwanbr0" ||
				cfg.BGP.NeighborsV6[0].BFD == nil ||
				*cfg.BGP.NeighborsV6[0].BFD != wantV6 {
				t.Fatalf(
					"NeighborsV6[0] = %+v, want fe80::1 on enmwanbr0 and %+v",
					cfg.BGP.NeighborsV6[0],
					wantV6,
				)
			}
		},
	)

	invalidCases := []struct {
		name string
		toml string
	}{
		{
			name: "invalid dynamic_bfd min_tx_millis",
			toml: "[bgp]\n[bgp.dynamic_bfd]\nmin_tx_millis = 4294968\n",
		},
		{
			name: "invalid IPv4 neighbor bfd min_rx_millis",
			toml: "[[bgp.neighbors]]\naddress = \"10.250.250.1\"\n[bgp.neighbors.bfd]\nmin_rx_millis = 4294968\n",
		},
		{
			name: "invalid IPv6 neighbor bfd min_tx_millis",
			toml: "[[bgp.neighbors_v6]]\naddress = \"fe80::1\"\n[bgp.neighbors_v6.bfd]\nmin_tx_millis = 4294968\n",
		},
	}

	for _, tc := range invalidCases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				configPath := filepath.Join(t.TempDir(), "config.toml")
				if err := os.WriteFile(configPath, []byte(tc.toml), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}

				_, err := LoadPath(configPath)
				if err == nil {
					t.Fatalf("LoadPath accepted invalid BFD config %q", tc.toml)
				}

				if !strings.Contains(err.Error(), bfd.ErrInterval.Error()) {
					t.Fatalf("LoadPath err = %q, want %q", err, bfd.ErrInterval)
				}
			},
		)
	}
}

func TestLoadPathDefaultsEmptyAPITCPAddr(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(configPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadPath(configPath)
	if err != nil {
		t.Fatalf("LoadPath: %v", err)
	}

	if cfg.API.SocketPath != "/run/mwan-daemon.sock" {
		t.Fatalf("api socket path = %q, want /run/mwan-daemon.sock", cfg.API.SocketPath)
	}

	if cfg.API.TCPAddr != "" {
		t.Fatalf("api tcp_addr = %q, want empty", cfg.API.TCPAddr)
	}

	if cfg.Metrics.OTLPEndpoint != "" {
		t.Fatalf("metrics otlp_endpoint = %q, want empty", cfg.Metrics.OTLPEndpoint)
	}

	if cfg.Metrics.OTLPInsecure {
		t.Fatal("metrics otlp_insecure = true, want false")
	}
}

func TestLoadMetricsOTLPConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.toml")
	configText := "[metrics]\notlp_endpoint = \"http://127.0.0.1:4318\"\notlp_insecure = true\n"
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadPath(configPath)
	if err != nil {
		t.Fatalf("LoadPath: %v", err)
	}

	if cfg.Metrics.OTLPEndpoint != "http://127.0.0.1:4318" {
		t.Fatalf("metrics otlp_endpoint = %q, want http://127.0.0.1:4318", cfg.Metrics.OTLPEndpoint)
	}

	if !cfg.Metrics.OTLPInsecure {
		t.Fatal("metrics otlp_insecure = false, want true")
	}
}
