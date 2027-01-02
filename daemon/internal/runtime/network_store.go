package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkstore"
	"goodkind.io/mwan/daemon/networkstore/filestore"
	"goodkind.io/mwan/daemon/networkstore/sqlitestore"
)

var errUnsupportedNetworkStoreBackend = errors.New("unsupported network_store backend")

type openedNetworkBackend struct {
	backend networkstore.Backend
}

func openNetworkBackend(
	ctx context.Context,
	section config.NetworkStoreSection,
	fallbackPath string,
) (openedNetworkBackend, error) {
	backendName := section.Backend
	if backendName == "" {
		backendName = config.NetworkStoreBackendFile
	}

	sourcePath := section.Path
	if sourcePath == "" {
		sourcePath = fallbackPath
	}

	switch backendName {
	case config.NetworkStoreBackendFile:
		if sourcePath == "" {
			sourcePath = networkjson.DefaultPath
		}

		store, err := filestore.New(sourcePath)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"runtime: open file network store failed",
				"path",
				sourcePath,
				"err",
				err,
			)

			return openedNetworkBackend{backend: nil}, fmt.Errorf(
				"open file network store %s: %w",
				sourcePath,
				err,
			)
		}

		return openedNetworkBackend{backend: store}, nil
	case config.NetworkStoreBackendSQLite:
		store, err := sqlitestore.Open(ctx, sourcePath)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"runtime: open sqlite network store failed",
				"path",
				sourcePath,
				"err",
				err,
			)

			return openedNetworkBackend{backend: nil}, fmt.Errorf(
				"open sqlite network store %s: %w",
				sourcePath,
				err,
			)
		}

		return openedNetworkBackend{backend: store}, nil
	default:
		slog.ErrorContext(
			ctx,
			"runtime: unsupported network store backend",
			"backend",
			backendName,
			"err",
			errUnsupportedNetworkStoreBackend,
		)

		return openedNetworkBackend{backend: nil}, fmt.Errorf(
			"%w: %q",
			errUnsupportedNetworkStoreBackend,
			backendName,
		)
	}
}
