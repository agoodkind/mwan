package yangschema

import (
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"goodkind.io/mwan/daemon/yangpub/schema"
)

const (
	tempDirPattern             = "mwan-yangschema-*"
	tempFileMode   fs.FileMode = 0o600
)

// LoadEmbedded loads the embedded YANG modules into a libyang context.
//
// Unit tests and validation tools without an installed schema directory call
// LoadEmbedded to extract all modules from schema.Modules into a temporary
// directory. Callers must call Schema.Close to release the libyang context
// and remove that temporary directory.
//
// Example:
//
//	Command mwan-daemon check-network validates a file against embedded
//	models in a temporary directory and deletes that directory afterward.
func LoadEmbedded() (*Schema, error) {
	tempDir, err := os.MkdirTemp("", tempDirPattern)
	if err != nil {
		return nil, embeddedFailed("create the temporary schema directory", os.TempDir(), err)
	}

	loaded, err := loadEmbeddedFrom(tempDir)
	if err != nil {
		if removeErr := os.RemoveAll(tempDir); removeErr != nil {
			slog.Warn(
				"yangschema: remove the temporary schema directory failed",
				"dir",
				tempDir,
				"err",
				removeErr,
			)
		}

		return nil, err
	}

	return loaded, nil
}

func loadEmbeddedFrom(tempDir string) (*Schema, error) {
	for _, module := range schema.Modules() {
		content, err := schema.Read(module.File)
		if err != nil {
			return nil, embeddedFailed("read the embedded module", module.File, err)
		}

		path := filepath.Join(tempDir, module.File)
		if err := os.WriteFile(path, content, tempFileMode); err != nil {
			return nil, embeddedFailed("write the temporary schema module", path, err)
		}
	}

	ctx, err := newContext(tempDir)
	if err != nil {
		slog.Error("yangschema: load the embedded schema failed", "dir", tempDir, "err", err)

		return nil, fmt.Errorf("yangschema: load the embedded schema from %s: %w", tempDir, err)
	}

	return &Schema{ctx: ctx, tempDir: tempDir}, nil
}

func embeddedFailed(operation string, name string, err error) error {
	slog.Error("yangschema: "+operation+" failed", "name", name, "err", err)

	return fmt.Errorf("yangschema: %s %s: %w", operation, name, err)
}
