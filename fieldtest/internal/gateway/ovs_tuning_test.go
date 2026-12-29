package gateway

// Unit tests for OVS tuning operations verify ovs-vsctl output unquoting,
// other_config key and hexadecimal PMD mask validation, RX queue bounds, and
// SSH configuration checks for GetOVSOtherConfig and SetPMDCores.
//
// Example:
//
//	Running go test ./internal/gateway verifies parseOVSConfigValue strips
//	double quotes around "0x80" and SetPMDCores rejects rxq=0 and non-hex masks.

import (
	"errors"
	"log/slog"
	"testing"
)

func TestParseOVSConfigValue(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "\n", want: ""},
		{raw: "\"0x80\"\n", want: "0x80"},
		{raw: "0xf0\n", want: "0xf0"},
		{raw: "  \"\"  \n", want: ""},
	}

	for _, tc := range cases {
		if got := parseOVSConfigValue(tc.raw); got != tc.want {
			t.Fatalf("parseOVSConfigValue(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestOVSTuningValidation(t *testing.T) {
	t.Parallel()

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
	}

	if _, err := client.GetOVSOtherConfig(t.Context(), ""); !errors.Is(
		err,
		errOVSOtherConfigKeyInvalid,
	) {
		t.Fatalf("GetOVSOtherConfig(empty) error = %v, want %v", err, errOVSOtherConfigKeyInvalid)
	}

	if _, err := client.GetOVSOtherConfig(t.Context(), "pmd-cpu-mask;rm"); !errors.Is(
		err,
		errOVSOtherConfigKeyInvalid,
	) {
		t.Fatalf("GetOVSOtherConfig(bad) error = %v, want %v", err, errOVSOtherConfigKeyInvalid)
	}

	if err := client.SetPMDCores(t.Context(), "0xzz", 1); !errors.Is(err, errPMDMaskInvalid) {
		t.Fatalf("SetPMDCores(bad mask) error = %v, want %v", err, errPMDMaskInvalid)
	}

	if err := client.SetPMDCores(t.Context(), "0x", 1); !errors.Is(err, errPMDMaskInvalid) {
		t.Fatalf("SetPMDCores(0x) error = %v, want %v", err, errPMDMaskInvalid)
	}

	if err := client.SetPMDCores(t.Context(), "0x80", 0); !errors.Is(err, errPMDRXQueuesInvalid) {
		t.Fatalf("SetPMDCores(rxq=0) error = %v, want %v", err, errPMDRXQueuesInvalid)
	}

	if _, err := client.GetOVSOtherConfig(t.Context(), ovsPMDCPUMaskKey); !errors.Is(
		err,
		errSSHHostMissing,
	) {
		t.Fatalf("GetOVSOtherConfig(valid) error = %v, want %v", err, errSSHHostMissing)
	}

	if _, err := client.GetOVSInterfaceOption(t.Context(), "", "n_rxq"); !errors.Is(
		err,
		errOVSInterfaceInvalid,
	) {
		t.Fatalf("GetOVSInterfaceOption(empty) error = %v, want %v", err, errOVSInterfaceInvalid)
	}

	if _, err := client.GetOVSInterfaceOption(t.Context(), "p0;rm", "n_rxq"); !errors.Is(
		err,
		errOVSInterfaceInvalid,
	) {
		t.Fatalf("GetOVSInterfaceOption(bad) error = %v, want %v", err, errOVSInterfaceInvalid)
	}

	if _, err := client.GetOVSInterfaceOption(t.Context(), "p0", "n_rxq;rm"); !errors.Is(
		err,
		errOVSOtherConfigKeyInvalid,
	) {
		t.Fatalf(
			"GetOVSInterfaceOption(bad key) error = %v, want %v",
			err,
			errOVSOtherConfigKeyInvalid,
		)
	}

	if _, err := client.GetOVSInterfaceOption(t.Context(), "p0", "n_rxq"); !errors.Is(
		err,
		errSSHHostMissing,
	) {
		t.Fatalf("GetOVSInterfaceOption(valid) error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.SetPMDCores(t.Context(), "0xc0", 2); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("SetPMDCores(valid) error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.SetPMDCores(t.Context(), "", 1); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("SetPMDCores(clear) error = %v, want %v", err, errSSHHostMissing)
	}

	if _, err := client.DumpGroups(t.Context(), ""); !errors.Is(err, errOVSBridgeInvalid) {
		t.Fatalf("DumpGroups(empty) error = %v, want %v", err, errOVSBridgeInvalid)
	}

	if _, err := client.DumpGroups(t.Context(), "br-mwan"); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("DumpGroups(valid) error = %v, want %v", err, errSSHHostMissing)
	}

	if _, err := client.DumpConntrack(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("DumpConntrack() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.RestoreOVSGroups(t.Context(), "br-mwan", nil); !errors.Is(
		err,
		errOVSGroupsEmpty,
	) {
		t.Fatalf("RestoreOVSGroups(empty) error = %v, want %v", err, errOVSGroupsEmpty)
	}

	if err := client.RestoreOVSGroups(
		t.Context(),
		"br-mwan",
		[]string{"group_id=1,type=select,bucket=weight:2,actions=resubmit(,31)"},
	); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("RestoreOVSGroups(valid) error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.FlushDatapathFlows(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("FlushDatapathFlows() error = %v, want %v", err, errSSHHostMissing)
	}

	if _, err := client.DumpDatapathFlows(t.Context()); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("DumpDatapathFlows() error = %v, want %v", err, errSSHHostMissing)
	}

	if err := client.SetOVSPortState(t.Context(), "", "en3f0pf0sf12", false); !errors.Is(
		err,
		errOVSBridgeInvalid,
	) {
		t.Fatalf("SetOVSPortState(empty bridge) error = %v, want %v", err, errOVSBridgeInvalid)
	}

	if err := client.SetOVSPortState(t.Context(), "br-mwan", "bad;port", false); !errors.Is(
		err,
		errOVSInterfaceInvalid,
	) {
		t.Fatalf("SetOVSPortState(bad port) error = %v, want %v", err, errOVSInterfaceInvalid)
	}

	if err := client.SetOVSPortState(t.Context(), "br-mwan", "en3f0pf0sf12", true); !errors.Is(
		err,
		errSSHHostMissing,
	) {
		t.Fatalf("SetOVSPortState(valid) error = %v, want %v", err, errSSHHostMissing)
	}
}
