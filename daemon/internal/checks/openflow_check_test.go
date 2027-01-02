package checks_test

// OpenFlow check-network tests invoke the exported check-network command to
// verify that valid OVS configurations pass and malformed, unknown-port,
// missing-prerequisite, or duplicate rules fail with exit status 1.
//
// Example:
//
//	Input:  mwan-daemon check-network docs/ovs/one-isp-vlan-dhcp.jsonc <schema>
//	Output: exit status 0 after YANG, structural, and libopenvswitch validation

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/core/output"
	yangpub "goodkind.io/mwan/daemon/internal/backends/sysrepo"
	"goodkind.io/mwan/daemon/internal/checks"
)

const (
	ovsExampleDoc  = "../../../docs/ovs/one-isp-vlan-dhcp.jsonc"
	ovsOpenFlowDoc = "../../networkload/testdata/ovs-openflow.json"
)

func writeTestSchemaDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if _, err := yangpub.WriteSchema(dir); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	return dir
}

func runExportedCheckNetwork(t *testing.T, path string, schemaDir string) (int, string) {
	t.Helper()

	var cmd *cobra.Command

	presenterFor := func(current *cobra.Command) (output.Presenter, error) {
		return output.Presenter{Format: output.FormatText, Out: current.OutOrStdout()}, nil
	}

	for _, candidate := range checks.Commands(presenterFor) {
		if candidate.Name() == "check-network" {
			cmd = candidate

			break
		}
	}

	if cmd == nil {
		t.Fatal("check-network command not found in checks.Commands()")
	}

	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs([]string{path, schemaDir})

	err := cmd.ExecuteContext(t.Context())
	if err == nil {
		return 0, output.String()
	}

	var exitErr checks.ExitCodeError
	if errors.As(err, &exitErr) {
		return int(exitErr), output.String()
	}

	t.Fatalf("unexpected error from check-network: %v", err)

	return -1, output.String()
}

func writeMutatedOVSDoc(t *testing.T, old string, replacement string) string {
	t.Helper()

	body, err := os.ReadFile(ovsOpenFlowDoc)
	if err != nil {
		t.Fatalf("read %s: %v", ovsOpenFlowDoc, err)
	}

	mutated := strings.Replace(string(body), old, replacement, 1)
	if mutated == string(body) {
		t.Fatalf("fixture omits %q", old)
	}

	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, []byte(mutated), 0o600); err != nil {
		t.Fatalf("write mutated fixture: %v", err)
	}

	return path
}

func TestCheckNetworkValidatesOpenFlowRules(t *testing.T) {
	t.Parallel()

	schemaDir := writeTestSchemaDir(t)

	t.Run(
		"accepts docs one-isp-vlan-dhcp example",
		func(t *testing.T) {
			t.Parallel()

			code, output := runExportedCheckNetwork(t, ovsExampleDoc, schemaDir)
			if code != 0 {
				t.Fatalf("check-network exited %d, want 0:\n%s", code, output)
			}
		},
	)

	cases := []struct {
		name        string
		old         string
		replacement string
		want        string
	}{
		{
			name:        "unknown output port",
			old:         `{"id": 1, "output": "mwan-of-a"}`,
			replacement: `{"id": 1, "output": "ghost0"}`,
			want:        "unknown OVS port",
		},
		{
			name:        "missing protocol prerequisite",
			old:         `"match": {"in-port": "mwan-of-in", "protocol": "ipv6"}`,
			replacement: `"match": {"in-port": "mwan-of-in", "tp-dst": 443}`,
			want:        "required protocol match",
		},
		{
			name: "duplicate table priority match",
			old:  `"name": "forward-ipv6",`,
			replacement: `"name": "forward-ipv6-dup", "table": 1, "priority": 100, ` +
				`"match": {"in-port": "mwan-of-in", "protocol": "ip"}, ` +
				`"action": [{"id": 1, "drop": {}}]}, {"name": "forward-ipv6",`,
			want: "identical tables, priorities, and matches",
		},
		{
			name: "backward goto-table caught by libopenvswitch",
			old: `"table": 1,` + "\n" +
				`            "priority": 100,` + "\n" +
				`            "match": {"in-port": "mwan-of-in", "protocol": "ip"},` + "\n" +
				`            "action": [{"id": 1, "output": "mwan-of-a"}]`,
			replacement: `"table": 5,` + "\n" +
				`            "priority": 100,` + "\n" +
				`            "match": {"in-port": "mwan-of-in", "protocol": "ip"},` + "\n" +
				`            "action": [{"id": 1, "goto-table": 3}]`,
			want: "compile OpenFlow rule",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				path := writeMutatedOVSDoc(t, tc.old, tc.replacement)

				code, output := runExportedCheckNetwork(t, path, schemaDir)
				if code != 1 {
					t.Fatalf("check-network(%s) exited %d, want 1:\n%s", tc.name, code, output)
				}

				if !strings.Contains(output, tc.want) {
					t.Fatalf("check-network(%s) output = %q, want %q", tc.name, output, tc.want)
				}
			},
		)
	}
}
