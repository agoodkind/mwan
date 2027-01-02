package sysrepo

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/google/renameio/v2"
	"goodkind.io/mwan/daemon/yangpub/schema"
)

// WriteSchema writes embedded YANG modules into dir while preserving file
// timestamps when the installed bytes already match.
//
// Installer commands call WriteSchema when configuring sysrepo model search
// paths. The returned Model slice lists modules in dependency installation
// order referencing files inside dir.
//
// Example:
//
//	Running mwan-daemon link-setup against an unchanged
//	/usr/local/share/wanconfig/yang keeps existing module mtimes intact.
func WriteSchema(dir string) ([]Model, error) {
	models, _, err := WriteSchemaChanges(dir)

	return models, err
}

// WriteSchemaChanges writes embedded YANG modules and reports changed paths.
//
// It creates dir if absent, reads each embedded module from schema.Modules,
// and writes files atomically so unchanged modules keep existing mtimes.
//
// Example:
//
//	Running link-setup on a fresh host writes goodkind-mwan-steering.yang
//	and returns that path in the changed slice for installer logging.
func WriteSchemaChanges(dir string) ([]Model, []string, error) {
	if err := os.MkdirAll(dir, schema.DirMode); err != nil {
		return nil, nil, schemaFailed("create the schema directory", dir, err)
	}

	modules := schema.Modules()
	models := make([]Model, 0, len(modules))
	var changed []string

	for _, module := range modules {
		content, err := schema.Read(module.File)
		if err != nil {
			return nil, changed, schemaFailed("read the embedded module", module.File, err)
		}

		path := filepath.Join(dir, module.File)
		wrote, err := writeIfChanged(path, content, schema.FileMode)
		if err != nil {
			return nil, changed, schemaFailed("write the schema module", module.File, err)
		}

		if wrote {
			changed = append(changed, path)
		}

		models = append(models, Model{Path: path, Features: module.Features, Update: module.Update})
	}

	return models, changed, nil
}

func writeIfChanged(path string, content []byte, mode os.FileMode) (bool, error) {
	existing, err := os.ReadFile(path)
	if err == nil && bytes.Equal(existing, content) {
		return false, nil
	}

	if err != nil && !os.IsNotExist(err) {
		slog.Warn("read existing schema failed", "path", path, "err", err)

		return false, fmt.Errorf("read existing schema %s: %w", path, err)
	}

	if err := renameio.WriteFile(path, content, mode); err != nil {
		slog.Warn("write schema failed", "path", path, "err", err)

		return false, fmt.Errorf("write schema %s: %w", path, err)
	}

	return true, nil
}

func schemaFailed(operation string, name string, err error) error {
	slog.Warn("sysrepo: "+operation+" failed", "name", name, "err", err)

	return fmt.Errorf("%s %s: %w", operation, name, err)
}
