package runtime

import (
	"context"
	"log/slog"
	"testing"

	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

func withPrivateRepositoryForTest(
	t *testing.T,
	ctx context.Context,
	log *slog.Logger,
	flags checks.SelftestOptions,
	run func(yangpub.Publisher),
) {
	t.Helper()
	if err := checks.WithPrivateRepository(ctx, log, flags, run); err != nil {
		t.Fatal(err)
	}
}

func selftestModelsDir(t *testing.T) string {
	t.Helper()
	modelsDir := t.TempDir()
	if _, err := yangpub.WriteSchema(modelsDir); err != nil {
		t.Fatalf("write the embedded schema: %v", err)
	}

	return modelsDir
}
