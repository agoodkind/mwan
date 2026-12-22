package runtime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/networkd"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	exitCheckOK     = 0
	exitCheckFailed = 1
	exitCheckUsage  = checks.ExitCheckUsage
)

func runCheckNetworkdCommand(t *testing.T, arguments ...string) (int, string) {
	t.Helper()
	var output bytes.Buffer
	code := Run(
		append([]string{"check-networkd"}, arguments...),
		strings.NewReader(""),
		&output,
		&output,
		slog.New(slog.DiscardHandler),
	)

	return code, output.String()
}

func webpassIPv6NoDHCP(t *testing.T) string {
	t.Helper()

	return modifiedNetwork(
		t,
		networkReplacement{
			old: `          "goodkind-mwan-steering:dhcp": false,` + "\n",
			new: "",
		},
	)
}

func renderedNetworkdFixture(t *testing.T) (string, string) {
	t.Helper()
	body, err := os.ReadFile("../../yang/instances/network-freeform.json")
	if err != nil {
		t.Fatal(err)
	}

	parent := `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`
	vlan := `{"name":"provider397","type":"iana-if-type:l2vlan","goodkind-mwan-steering:link-files":"rendered","goodkind-mwan-steering:link":{"vlan":{"parent":"enwebpass0","id":397}}},`
	document := strings.Replace(string(body), parent, vlan+parent, 1)
	if document == string(body) {
		t.Fatal("fixture lacks internal interface")
	}

	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := networkload.Load(path, networkSchemaDirForTest(t))
	if err != nil || len(loaded.Rejected) != 0 {
		t.Fatalf("load fixture: %v; rejected=%v", err, loaded)
	}

	tables := make(map[connectionid.ID]int, len(loaded.WAN))
	for id, provider := range loaded.WAN {
		tables[connectionid.ID(id)] = provider.TableID
	}

	directory := t.TempDir()
	if _, err := networkd.WriteDir(
		directory,
		loaded.Connections,
		tables,
		boot.NPTPreservation(loaded),
	); err != nil {
		t.Fatal(err)
	}

	return path, directory
}

func TestCheckNetworkdCommand(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		modify func(*testing.T, string)
		want   int
		report string
	}{
		{
			"real render with foreign units",
			func(t *testing.T, dir string) {
				writeCheckedUnit(
					t,
					dir,
					"10-att.network",
					"# Hand authored\n[Match]\nName=enatt0\n",
				)
				writeCheckedUnit(
					t,
					dir,
					"10-legacy.network",
					networkd.Marker+" foreign\n[Match]\nName=legacy\n",
				)
			},
			exitCheckOK,
			"networkd units match configured intent",
		},
		{
			"missing expected unit",
			func(t *testing.T, dir string) {
				if err := os.Remove(filepath.Join(dir, "20-enwebpass0.link")); err != nil {
					t.Fatal(err)
				}
			},
			exitCheckFailed,
			"20-enwebpass0.link",
		},
		{
			"corrupt expected unit",
			func(t *testing.T, dir string) {
				writeCheckedUnit(t, dir, "20-enwebpass0.network", "[Match]\nName=wrong\n")
			},
			exitCheckFailed,
			"20-enwebpass0.network: content differs",
		},
		{
			"missing VLAN parent reference",
			func(t *testing.T, dir string) {
				path := filepath.Join(dir, "20-enwebpass0.network")
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}

				changed := strings.Replace(string(body), "VLAN=provider397\n", "", 1)
				if changed == string(body) {
					t.Fatal("parent unit lacks VLAN reference")
				}

				writeCheckedUnit(t, dir, filepath.Base(path), changed)
			},
			exitCheckFailed,
			"20-enwebpass0.network: content differs",
		},
		{
			"nonregular expected unit",
			func(t *testing.T, dir string) {
				path := filepath.Join(dir, "20-provider397.netdev")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}

				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			exitCheckFailed,
			"20-provider397.netdev: expected a regular unit file",
		},
		{
			"stale marked unit",
			func(t *testing.T, dir string) {
				writeCheckedUnit(t, dir, "20-retired.network", networkd.Marker)
			},
			exitCheckFailed,
			"20-retired.network: stale generated unit",
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				document, directory := renderedNetworkdFixture(t)
				testCase.modify(t, directory)
				before := checkedUnitDirectory(t, directory)
				code, report := runCheckNetworkdCommand(
					t,
					document,
					networkSchemaDirForTest(t),
					directory,
				)
				if code != testCase.want || !strings.Contains(report, testCase.report) {
					t.Fatalf(
						"check-networkd exit=%d, want=%d; report must include %q:\n%s",
						code,
						testCase.want,
						testCase.report,
						report,
					)
				}

				if after := checkedUnitDirectory(t, directory); !reflect.DeepEqual(before, after) {
					t.Fatalf("check-networkd changed unit files: before=%v after=%v", before, after)
				}

				t.Logf("exit=%d report=%s", code, report)
			},
		)
	}

	for _, count := range []int{0, 2, 4} {
		arguments := make([]string, count)
		code, report := runCheckNetworkdCommand(t, arguments...)
		if code != exitCheckUsage {
			t.Fatalf("argument count %d: exit=%d; %s", count, code, report)
		}
	}

	directory := t.TempDir()
	before := checkedUnitDirectory(t, directory)
	code, report := runCheckNetworkdCommand(
		t,
		webpassIPv6NoDHCP(t),
		networkSchemaDirForTest(t),
		directory,
	)
	if code != exitCheckFailed ||
		!strings.Contains(report, "provider entry rejected: interface enwebpass0") {
		t.Fatalf("partial rejected provider: exit=%d; %s", code, report)
	}

	if !reflect.DeepEqual(before, checkedUnitDirectory(t, directory)) {
		t.Fatal("rejected document changed unit files")
	}
}

func writeCheckedUnit(t *testing.T, directory string, name string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type checkedUnitState struct {
	Mode     fs.FileMode
	Modified time.Time
	Content  string
}

func checkedUnitDirectory(t *testing.T, directory string) map[string]checkedUnitState {
	t.Helper()
	states := map[string]checkedUnitState{}
	if err := filepath.WalkDir(
		directory,
		func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			info, err := entry.Info()
			if err != nil {
				return err
			}

			state := checkedUnitState{Mode: info.Mode(), Modified: info.ModTime(), Content: ""}
			if info.Mode().IsRegular() {
				content, err := os.ReadFile(path)
				if err != nil {
					return err
				}

				state.Content = string(content)
			}

			states[path] = state

			return nil
		},
	); err != nil {
		t.Fatal(err)
	}

	return states
}

func stubWANFirewallBaseline(
	t *testing.T,
	fn func(context.Context, string) error,
) {
	t.Helper()
	previous := applyWANFirewallBaseline
	applyWANFirewallBaseline = fn
	t.Cleanup(func() {
		applyWANFirewallBaseline = previous
	})
}

func TestIfMgrWANStartupNetworkPath(t *testing.T) {
	const customPath = "/etc/mwan/custom-network.json"
	errBootstrap := errors.New("test firewall bootstrap stopped startup")

	tests := []struct {
		name     string
		args     []string
		wantPath string
	}{
		{
			name:     "omitted flag uses default",
			args:     []string{"--role", "wan"},
			wantPath: networkjson.DefaultPath,
		},
		{
			name:     "empty flag uses default",
			args:     []string{"--role", "wan", "--network="},
			wantPath: networkjson.DefaultPath,
		},
		{
			name:     "custom flag uses supplied path",
			args:     []string{"--role", "wan", "--network=" + customPath},
			wantPath: customPath,
		},
	}

	for _, test := range tests {
		run := func(t *testing.T) {
			var bootstrapPath string
			calls := 0
			stubWANFirewallBaseline(
				t,
				func(_ context.Context, path string) error {
					calls++
					bootstrapPath = path

					return errBootstrap
				},
			)

			command := newRunCommand(Manifest{})
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs(test.args)
			if err := command.ExecuteContext(t.Context()); !errors.Is(err, errBootstrap) {
				t.Fatalf("mwan-daemon returned %v, want firewall bootstrap error", err)
			}

			if calls != 1 {
				t.Errorf("firewall bootstrap calls = %d, want 1", calls)
			}

			if bootstrapPath != test.wantPath {
				t.Errorf(
					"firewall bootstrap network path = %q, want %q",
					bootstrapPath,
					test.wantPath,
				)
			}
		}
		t.Run(test.name, run)
	}
}

func TestWANFirewallBaselineAppliedOnce(t *testing.T) {
	dir := t.TempDir()
	invalidConfig := filepath.Join(dir, "invalid.toml")
	if err := os.WriteFile(invalidConfig, []byte("not = [valid toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wanConfig := filepath.Join(dir, "wan.toml")
	wanTOML := "[daemon]\nrole = \"wan\"\n"
	if err := os.WriteFile(wanConfig, []byte(wanTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	missingNetwork := filepath.Join(dir, "missing-network.json")
	missingSchema := filepath.Join(dir, "missing-schema")

	t.Run(
		"explicit wan role protects before invalid TOML",
		func(t *testing.T) {
			var paths []string
			stubWANFirewallBaseline(
				t,
				func(_ context.Context, path string) error {
					paths = append(paths, path)

					return nil
				},
			)

			command := newRunCommand(Manifest{})
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs([]string{
				"--role",
				"wan",
				"--config",
				invalidConfig,
				"--network",
				missingNetwork,
			})
			if err := command.ExecuteContext(t.Context()); err == nil {
				t.Fatal("expected TOML load error, got nil")
			}

			if !reflect.DeepEqual(paths, []string{missingNetwork}) {
				t.Fatalf("bootstrap paths = %v, want [%s]", paths, missingNetwork)
			}
		},
	)

	t.Run(
		"explicit wan role with valid TOML applies once",
		func(t *testing.T) {
			var paths []string
			stubWANFirewallBaseline(
				t,
				func(_ context.Context, path string) error {
					paths = append(paths, path)

					return nil
				},
			)

			command := newRunCommand(Manifest{})
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs([]string{
				"--role",
				"wan",
				"--config",
				wanConfig,
				"--network",
				missingNetwork,
				"--schema-dir",
				missingSchema,
			})
			if err := command.ExecuteContext(t.Context()); err == nil {
				t.Fatal("expected missing network config error, got nil")
			}

			if !reflect.DeepEqual(paths, []string{missingNetwork}) {
				t.Fatalf("bootstrap paths = %v, want [%s]", paths, missingNetwork)
			}
		},
	)

	t.Run(
		"configured wan role without flag applies once",
		func(t *testing.T) {
			var paths []string
			stubWANFirewallBaseline(
				t,
				func(_ context.Context, path string) error {
					paths = append(paths, path)

					return nil
				},
			)

			command := newRunCommand(Manifest{})
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs([]string{
				"--config",
				wanConfig,
				"--network",
				missingNetwork,
				"--schema-dir",
				missingSchema,
			})
			if err := command.ExecuteContext(t.Context()); err == nil {
				t.Fatal("expected missing network config error, got nil")
			}

			if !reflect.DeepEqual(paths, []string{missingNetwork}) {
				t.Fatalf("bootstrap paths = %v, want [%s]", paths, missingNetwork)
			}
		},
	)

	t.Run(
		"direct RunDaemon applies once",
		func(t *testing.T) {
			var paths []string
			stubWANFirewallBaseline(
				t,
				func(_ context.Context, path string) error {
					paths = append(paths, path)

					return nil
				},
			)

			cfg, err := config.LoadPath(wanConfig)
			if err != nil {
				t.Fatal(err)
			}

			err = RunDaemon(
				t.Context(),
				cfg,
				RunOptions{NetworkPath: missingNetwork, SchemaDir: missingSchema},
				io.Discard,
				nil,
			)
			if err == nil {
				t.Fatal("expected missing network config error, got nil")
			}

			if !reflect.DeepEqual(paths, []string{missingNetwork}) {
				t.Fatalf("bootstrap paths = %v, want [%s]", paths, missingNetwork)
			}
		},
	)
}
