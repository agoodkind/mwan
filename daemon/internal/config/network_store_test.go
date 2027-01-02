package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/daemon/internal/config"
)

func TestLoadNetworkStoreSectionValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		tomlBody    string
		wantErr     bool
		wantBackend string
		wantPath    string
	}{
		{
			name:        "omitted section defaults to empty file backend",
			tomlBody:    "hostname = \"gw\"\n",
			wantErr:     false,
			wantBackend: "",
			wantPath:    "",
		},
		{
			name:        "explicit file backend with custom path",
			tomlBody:    "[network_store]\nbackend = \"file\"\npath = \"/etc/mwan/custom.json\"\n",
			wantErr:     false,
			wantBackend: config.NetworkStoreBackendFile,
			wantPath:    "/etc/mwan/custom.json",
		},
		{
			name:        "sqlite backend with path",
			tomlBody:    "[network_store]\nbackend = \"sqlite\"\npath = \"/var/lib/mwan/network.db\"\n",
			wantErr:     false,
			wantBackend: config.NetworkStoreBackendSQLite,
			wantPath:    "/var/lib/mwan/network.db",
		},
		{
			name:     "sqlite backend without path fails",
			tomlBody: "[network_store]\nbackend = \"sqlite\"\n",
			wantErr:  true,
		},
		{
			name:     "unknown backend fails",
			tomlBody: "[network_store]\nbackend = \"postgres\"\npath = \"/tmp/net.db\"\n",
			wantErr:  true,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				cfgPath := filepath.Join(t.TempDir(), "config.toml")
				if err := os.WriteFile(cfgPath, []byte(tc.tomlBody), 0o600); err != nil {
					t.Fatal(err)
				}

				loaded, err := config.LoadPath(cfgPath)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("LoadPath = nil, want error for %s", tc.name)
					}

					return
				}

				if err != nil {
					t.Fatalf("LoadPath = %v, want nil", err)
				}

				if loaded.NetworkStore.Backend != tc.wantBackend ||
					loaded.NetworkStore.Path != tc.wantPath {
					t.Fatalf(
						"NetworkStore = %+v, want (%q, %q)",
						loaded.NetworkStore,
						tc.wantBackend,
						tc.wantPath,
					)
				}
			},
		)
	}
}
