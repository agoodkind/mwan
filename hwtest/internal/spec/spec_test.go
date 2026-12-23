package spec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadLabRejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lab.json")
	content := `{
  "name": "lab-a",
  "peer": {"name": "peer", "address": "192.0.2.10", "user": "root", "os": "linux", "arch": "amd64"},
  "card": {"name": "card", "address": "192.0.2.20", "user": "ubuntu", "os": "linux", "arch": "arm64"},
  "peer_ports": [{"name": "nic0", "role": "router", "peer_port": "p1"}],
  "card_ports": [{"name": "p1", "role": "router", "peer_port": "nic0"}],
  "baseline_checks": ["ovs-vsctl show"],
  "unexpected_key": true
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write lab file: %v", err)
	}

	if _, _, err := LoadLab(path); err == nil {
		t.Fatal("LoadLab succeeded with unknown field, want error")
	}
}

func TestLabRejectsDuplicateMAC(t *testing.T) {
	lab := Lab{
		Name: "lab-a",
		Peer: Machine{
			Name:    "peer",
			Address: "192.0.2.10",
			User:    "root",
			OS:      "linux",
			Arch:    "amd64",
		},
		Card: Machine{
			Name:    "card",
			Address: "192.0.2.20",
			User:    "ubuntu",
			OS:      "linux",
			Arch:    "arm64",
		},
		PeerPorts: []PortLink{
			{Name: "nic0", Role: "router", PeerPort: "p1", ExpectedMAC: "02:00:00:00:00:01"},
			{Name: "nic1", Role: "isp", PeerPort: "p0", ExpectedMAC: "02:00:00:00:00:01"},
		},
		CardPorts: []PortLink{
			{Name: "p1", Role: "router", PeerPort: "nic0"},
		},
		BaselineChecks: []string{"ip link"},
	}

	if err := lab.Validate(); err == nil {
		t.Fatal("Validate succeeded with duplicate MAC, want error")
	}
}

func TestPlanRejectsShortFullDelivery(t *testing.T) {
	plan := Plan{
		RunLabel: "test-run",
		MTUs:     []int{1500, 1600},
		Scenarios: []ScenarioSpec{
			{Name: "fixed_rate", DurationSeconds: 15, FullDelivery: true, Required: true},
		},
	}

	if err := plan.Validate(); err == nil {
		t.Fatal("Validate succeeded for 15s full_delivery scenario, want error")
	}
}

func TestPlanRequiresExplicitCardReboot(t *testing.T) {
	plan := Plan{
		RunLabel:        "test-run",
		MTUs:            []int{1500},
		AllowCardReboot: false,
		Scenarios: []ScenarioSpec{
			{Name: "card_reboot", DurationSeconds: 30, Required: true},
		},
	}

	if err := plan.Validate(); err == nil {
		t.Fatal("Validate succeeded for card_reboot without allow_card_reboot, want error")
	}

	plan.AllowCardReboot = true
	if err := plan.Validate(); err != nil {
		t.Fatalf("Validate failed with allow_card_reboot=true: %v", err)
	}
}

func TestLoadPlanValidAndHashes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	content := `{
  "run_label": "run-1",
  "mtus": [1500, 1600],
  "scenarios": [
    {"name": "plain_bridge", "duration_seconds": 600, "full_delivery": true, "required": true}
  ]
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write plan file: %v", err)
	}

	plan, hash, err := LoadPlan(path)
	if err != nil {
		t.Fatalf("LoadPlan failed: %v", err)
	}

	if plan.RunLabel != "run-1" || len(hash) != 64 {
		t.Fatalf("unexpected plan=%+v hash=%q", plan, hash)
	}
}
