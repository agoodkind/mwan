package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			text:        "[daemon.modules.health]\nstate_file = \"/run/mwan-health.state\"\n",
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
