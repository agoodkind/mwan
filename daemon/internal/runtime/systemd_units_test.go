package runtime

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkjson"
)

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
