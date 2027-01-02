package checks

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
)

const (
	minNetworkDocument = "../../yang/instances/network-min.json"
	lxcNetworkDocument = "../../yang/instances/network-lxc.json"
)

type networkReplacement struct {
	old string
	new string
}

func networkSchemaDirForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := yangpub.WriteSchema(dir); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	return dir
}

func modifiedNetwork(t *testing.T, replacements ...networkReplacement) string {
	t.Helper()

	return modifiedNetworkFrom(t, minNetworkDocument, replacements...)
}

func modifiedNetworkFrom(t *testing.T, base string, replacements ...networkReplacement) string {
	t.Helper()
	body, err := os.ReadFile(base)
	if err != nil {
		t.Fatalf("read %s: %v", base, err)
	}

	mutated := string(body)

	for _, replacement := range replacements {
		updated := strings.Replace(mutated, replacement.old, replacement.new, 1)
		if updated == mutated {
			t.Fatalf("network document omits %q", replacement.old)
		}

		mutated = updated
	}

	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, []byte(mutated), 0o600); err != nil {
		t.Fatalf("write document: %v", err)
	}

	return path
}

func runCheckNetworkCommand(t *testing.T, arguments ...string) (int, string) {
	t.Helper()
	cmd := newCheckNetworkCommand(func(current *cobra.Command) (output.Presenter, error) {
		return output.Presenter{Format: output.FormatText, Out: current.OutOrStdout()}, nil
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs(arguments)
	err := cmd.Execute()
	if err == nil {
		return exitCheckOK, buf.String()
	}

	var exitErr ExitCodeError
	if errors.As(err, &exitErr) {
		return int(exitErr), buf.String()
	}

	return ExitCheckUsage, buf.String()
}

func TestCheckNetwork(t *testing.T) {
	t.Parallel()

	removeManagementInterface := networkReplacement{
		old: "        \"management-interface\": \"enmgmt0\",\n",
		new: "",
	}

	cases := map[string]struct {
		document func(*testing.T) string
		want     int
		expect   []string
	}{
		"valid document with three providers": {
			document: func(*testing.T) string { return minNetworkDocument },
			want:     exitCheckOK,
			expect:   []string{"3 providers, 0 rejected"},
		},
		"valid document with one provider": {
			document: func(*testing.T) string { return lxcNetworkDocument },
			want:     exitCheckOK,
			expect:   []string{"1 providers, 0 rejected"},
		},
		"gateway with a management service and no management interface": {
			document: func(t *testing.T) string {
				return modifiedNetworkFrom(t, lxcNetworkDocument, removeManagementInterface)
			},
			want:   exitCheckFailed,
			expect: []string{"management interface: invalid interface name"},
		},
		"two rejected providers": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: "          \"from-prio\": 56,\n",
						new: "",
					},
					networkReplacement{
						old: "          \"from-prio\": 57,\n",
						new: "",
					},
				)
			},
			want: exitCheckFailed,
			expect: []string{
				"interface enwebpass0: wan webpass: from-prio is required",
				"interface enmbrains0: wan monkeybrains: from-prio is required",
				"1 providers, 2 rejected",
			},
		},
		"schema-invalid provider": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: "          \"name\": \"webpass\",\n",
						new: "",
					},
				)
			},
			want:   exitCheckFailed,
			expect: []string{"network configuration rejected"},
		},
		"duplicate routing table": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: "          \"table-id\": 200,\n",
						new: "          \"table-id\": 100,\n",
					},
				)
			},
			want:   exitCheckFailed,
			expect: []string{"table-id 100 is already taken"},
		},
		"shared provider label with explicit policy connection": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: `"name": "enwebpass0",`,
						new: `"name": "enwebpass0", "goodkind-mwan-steering:connection-id": "sonic-a",`,
					},
					networkReplacement{
						old: `"name": "enwan0",`,
						new: `"name": "enwan0", "goodkind-mwan-steering:connection-id": "sonic-b",`,
					},
					networkReplacement{old: `"name": "isp1",`, new: `"name": "webpass",`},
					networkReplacement{
						old: `"connection-id": "isp1"`,
						new: `"connection-id": "sonic-b"`,
					},
					networkReplacement{
						old: `"connection-id": "isp1"`,
						new: `"connection-id": "sonic-b"`,
					},
				)
			},
			want:   exitCheckOK,
			expect: []string{"3 providers, 0 rejected"},
		},
		"policy selects a provider label instead of a connection ID": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: `"name": "enwebpass0",`,
						new: `"name": "enwebpass0", "goodkind-mwan-steering:connection-id": "sonic-a",`,
					},
					networkReplacement{
						old: `"name": "enwan0",`,
						new: `"name": "enwan0", "goodkind-mwan-steering:connection-id": "sonic-b",`,
					},
					networkReplacement{old: `"name": "isp1",`, new: `"name": "webpass",`},
					networkReplacement{
						old: `"connection-id": "isp1"`,
						new: `"connection-id": "webpass"`,
					},
				)
			},
			want:   exitCheckFailed,
			expect: []string{"selects an unavailable connection"},
		},
		"no file at the path": {
			document: func(t *testing.T) string {
				t.Helper()

				return filepath.Join(t.TempDir(), "absent.json")
			},
			want:   exitCheckFailed,
			expect: []string{"network configuration rejected"},
		},
	}
	for name, testCase := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				code, output := runCheckNetworkCommand(
					t,
					testCase.document(t),
					networkSchemaDirForTest(t),
				)

				if code != testCase.want {
					t.Fatalf("exit code = %d, want %d\noutput: %s", code, testCase.want, output)
				}

				for _, want := range testCase.expect {
					if !strings.Contains(output, want) {
						t.Fatalf("output omits %q: %s", want, output)
					}
				}
			},
		)
	}
}

func TestCheckNetworkRequiresTwoArguments(t *testing.T) {
	t.Parallel()

	code, _ := runCheckNetworkCommand(t, minNetworkDocument)

	if code != ExitCheckUsage {
		t.Fatalf("exit code = %d, want %d", code, ExitCheckUsage)
	}
}

func TestCheckNetworkTranslation(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		document func(*testing.T) string
		want     int
		expect   string
	}{
		"configured and native policies": {
			document: func(*testing.T) string { return minNetworkDocument },
			want:     exitCheckOK,
			expect:   "3 providers, 0 rejected",
		},
		"delegated policy": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: `"goodkind-mwan-steering:dhcp": false,`,
						new: `"goodkind-mwan-steering:dhcp": true, "goodkind-mwan-steering:delegation": { "hint": "::/56" },`,
					},
					networkReplacement{
						old: `"external-source": "configured",` + "\n              " + `"external-prefix": "2001:db8:beef:200::/60",`,
						new: `"external-source": "delegated",`,
					},
					networkReplacement{
						old: `"external-address": "2001:db8:beef:200::102",`,
						new: `"external-host": "::102",`,
					},
				)
			},
			want:   exitCheckOK,
			expect: "3 providers, 0 rejected",
		},
		"IPv4 mode on IPv6": {
			document: func(t *testing.T) string {
				t.Helper()

				return modifiedNetwork(
					t,
					networkReplacement{
						old: `"mode": "ietf-nat:nptv6"`,
						new: `"mode": "ietf-nat:napt44"`,
					},
				)
			},
			want:   exitCheckFailed,
			expect: `wan webpass ipv6: translation mode "ietf-nat:napt44" is not supported`,
		},
	}
	for name, testCase := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()
				code, output := runCheckNetworkCommand(
					t,
					testCase.document(t),
					networkSchemaDirForTest(t),
				)
				if code != testCase.want || !strings.Contains(output, testCase.expect) {
					t.Fatalf(
						"check-network exit = %d, want %d; output must contain %q:\n%s",
						code,
						testCase.want,
						testCase.expect,
						output,
					)
				}
			},
		)
	}
}
