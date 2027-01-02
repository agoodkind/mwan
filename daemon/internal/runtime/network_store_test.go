package runtime

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkstore/sqlitestore"
)

func TestParseNetworkConfigAndLinkSetupFromSQLiteBackend(t *testing.T) {
	t.Parallel()

	samplePath := filepath.Join("..", "..", "networkload", "testdata", "ovs.json")
	rawDoc, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatalf("read sample network doc: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "network.db")
	seeded, err := sqlitestore.OpenOrCreate(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("OpenOrCreate: %v", err)
	}

	if _, err := seeded.Save(t.Context(), rawDoc); err != nil {
		_ = seeded.Close()
		t.Fatalf("Save sample doc: %v", err)
	}

	if err := seeded.Close(); err != nil {
		t.Fatalf("Close seeded db: %v", err)
	}

	schemaDir := networkSchemaDirForTest(t)
	storeCfg := config.NetworkStoreSection{
		Backend: config.NetworkStoreBackendSQLite,
		Path:    dbPath,
	}

	store, err := parseNetworkConfig(
		t.Context(),
		slog.Default(),
		"wan",
		RunOptions{SchemaDir: schemaDir},
		storeCfg,
	)
	if err != nil {
		t.Fatalf("parseNetworkConfig(sqlite): %v", err)
	}

	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("store.Close: %v", closeErr)
		}
	}()

	if store.BackendName() != config.NetworkStoreBackendSQLite {
		t.Fatalf("BackendName() = %q, want sqlite", store.BackendName())
	}

	if store.Current() == nil {
		t.Fatal("store.Current() = nil, want decoded config")
	}

	opened, err := openNetworkBackend(t.Context(), storeCfg, "")
	if err != nil {
		t.Fatalf("openNetworkBackend(sqlite): %v", err)
	}

	backend := opened.backend

	if closer, ok := backend.(interface{ Close() error }); ok {
		defer func() {
			_ = closer.Close()
		}()
	}

	report, err := boot.RunDir(
		t.Context(),
		boot.Options{
			NetworkPath: "",
			SchemaDir:   schemaDir,
			Backend:     backend,
		},
		t.TempDir(),
	)
	if err != nil {
		t.Fatalf("boot.RunDir(sqlite): %v", err)
	}

	if !report.OK {
		t.Fatalf("boot.RunDir report.OK = false (err=%q), want true", report.Error)
	}
}
