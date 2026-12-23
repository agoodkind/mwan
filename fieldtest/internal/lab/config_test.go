package lab_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/lab"
)

const validLabJSON = `{
  "gateway": {
    "grpc_address": "192.0.2.10:50051",
    "management_interface": "ens1f1",
    "network_config_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "expected_translated_ipv4": "203.0.113.10",
    "capabilities": ["openflow-dataplane", "physical-links"],
    "ports": [
      {"name": "p0", "speed_mbps": 25000},
      {"name": "p1", "speed_mbps": 25000}
    ]
  },
  "load_host": {
    "probe": {
      "namespace": "probe",
      "interface": "nic0",
      "speed_mbps": 25000,
      "ipv4": "10.0.0.2",
      "ipv6": "fd00:10::2",
      "translated_ipv6": "2001:db8:10:e9fe::2"
    },
    "isp": {
      "namespace": "isp",
      "interface": "nic1",
      "speed_mbps": 25000,
      "ipv4": "198.51.100.2",
      "ipv6": "2001:db8:20::2"
    },
    "test_route": {
      "namespace": "probe",
      "prefix": "198.51.100.128/32",
      "gateway": "10.0.0.1",
      "interface": "nic0"
    }
  }
}`

func TestDecodeValidAndHelpers(t *testing.T) {
	cfg, err := lab.Decode([]byte(validLabJSON))
	if err != nil {
		t.Fatalf("Decode valid lab.json: %v", err)
	}

	if !cfg.Gateway.HasCapability(lab.OpenFlowDataplane) {
		t.Fatal("expected openflow-dataplane capability")
	}

	if cfg.Gateway.HasCapability(lab.HardwareOffload) {
		t.Fatal("did not expect hardware-offload capability")
	}

	if got := cfg.Gateway.ResolvedSSHHost(); got != "192.0.2.10" {
		t.Fatalf("ResolvedSSHHost() = %q, want 192.0.2.10", got)
	}

	cfg.Gateway.SSHHost = "gw-mgmt.example.net"
	if got := cfg.Gateway.ResolvedSSHHost(); got != "gw-mgmt.example.net" {
		t.Fatalf("ResolvedSSHHost() with explicit ssh_host = %q, want gw-mgmt.example.net", got)
	}
}

func TestParseCapability(t *testing.T) {
	for _, want := range []lab.Capability{
		lab.OpenFlowDataplane,
		lab.HardwareOffload,
		lab.PhysicalLinks,
	} {
		got, err := lab.ParseCapability(" " + string(want) + " ")
		if err != nil {
			t.Fatalf("ParseCapability(%q): %v", want, err)
		}

		if got != want {
			t.Fatalf("ParseCapability(%q) = %q", want, got)
		}
	}

	if _, err := lab.ParseCapability("bluefield-2"); !errors.Is(err, lab.ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability, got %v", err)
	}
}

func TestDecodeRejectsInvalidCases(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(string) string
		wantErr error
	}{
		{
			name: "unknown field",
			mutate: func(raw string) string {
				return strings.Replace(raw, `"ssh_host"`, `"extra"`, 1) + ""
			},
			wantErr: nil,
		},
		{
			name: "trailing tokens",
			mutate: func(raw string) string {
				return raw + ` {}`
			},
			wantErr: lab.ErrInvalidConfig,
		},
		{
			name: "management port overlaps probe interface",
			mutate: func(raw string) string {
				return strings.Replace(raw, `"ens1f1"`, `"nic0"`, 1)
			},
			wantErr: lab.ErrManagementPortConflict,
		},
		{
			name: "missing probe translated_ipv6",
			mutate: func(raw string) string {
				return strings.Replace(
					raw,
					`"translated_ipv6": "2001:db8:10:e9fe::2"`,
					`"translated_ipv6": ""`,
					1,
				)
			},
			wantErr: lab.ErrInvalidConfig,
		},
		{
			name: "bad sha256 length",
			mutate: func(raw string) string {
				return strings.Replace(
					raw,
					"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					"abcd",
					1,
				)
			},
			wantErr: lab.ErrInvalidConfig,
		},
		{
			name: "duplicate capability",
			mutate: func(raw string) string {
				return strings.Replace(
					raw,
					`["openflow-dataplane", "physical-links"]`,
					`["openflow-dataplane", "openflow-dataplane"]`,
					1,
				)
			},
			wantErr: lab.ErrInvalidConfig,
		},
		{
			name: "same probe and isp namespace",
			mutate: func(raw string) string {
				return strings.Replace(raw, `"namespace": "isp"`, `"namespace": "probe"`, 1)
			},
			wantErr: lab.ErrInvalidConfig,
		},
	}

	for _, tc := range cases {
		if tc.wantErr == nil {
			continue
		}

		t.Run(
			tc.name,
			func(t *testing.T) {
				_, err := lab.Decode([]byte(tc.mutate(validLabJSON)))
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got err %v, want %v", err, tc.wantErr)
				}
			},
		)
	}
}

func TestDecodeRejectsUnknownField(t *testing.T) {
	bad := strings.Replace(validLabJSON, `"grpc_address"`, `"unknown_key": 1, "grpc_address"`, 1)
	if _, err := lab.Decode([]byte(bad)); !errors.Is(err, lab.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for unknown field, got %v", err)
	}
}

func TestLoadFile(t *testing.T) {
	if _, err := lab.Load(""); !errors.Is(err, lab.ErrInvalidConfig) {
		t.Fatalf("empty path: got %v, want ErrInvalidConfig", err)
	}

	path := filepath.Join(t.TempDir(), "lab.json")
	if err := os.WriteFile(path, []byte(validLabJSON), 0o600); err != nil {
		t.Fatalf("write temp lab.json: %v", err)
	}

	cfg, err := lab.Load(path)
	if err != nil {
		t.Fatalf("Load temp lab.json: %v", err)
	}

	if cfg.LoadHost.Probe.TranslatedIPv6 != "2001:db8:10:e9fe::2" {
		t.Fatalf("unexpected translated_ipv6: %q", cfg.LoadHost.Probe.TranslatedIPv6)
	}
}
