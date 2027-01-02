package main_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	backendsImportPrefix = "goodkind.io/mwan/daemon/internal/backends/"
	backendsDirPrefix    = "internal/backends/"
)

func TestDaemonBackendImportBoundaries(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	err := filepath.WalkDir(
		".",
		func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}

			if d.IsDir() {
				name := d.Name()
				if name == ".make" || name == "testdata" ||
					strings.HasPrefix(name, ".") && name != "." {
					return filepath.SkipDir
				}

				return nil
			}

			if !strings.HasSuffix(path, ".go") {
				return nil
			}

			cleanPath := filepath.ToSlash(path)
			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				t.Errorf("parse %s: %v", cleanPath, parseErr)

				return nil
			}

			checkDaemonFileBackendImports(t, cleanPath, file.Imports)

			return nil
		},
	)
	if err != nil {
		t.Fatalf("walk daemon module: %v", err)
	}
}

func checkDaemonFileBackendImports(
	t *testing.T,
	cleanPath string,
	imports []*ast.ImportSpec,
) {
	t.Helper()

	ownerTech := backendTechFromPath(cleanPath)
	if ownerTech == "" {
		return
	}

	for _, spec := range imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Errorf("unquote import in %s: %v", cleanPath, err)

			continue
		}

		if !strings.HasPrefix(importPath, backendsImportPrefix) {
			continue
		}

		targetTech := backendTechFromImport(importPath)
		if targetTech != "" && targetTech != ownerTech {
			t.Errorf(
				"%s (backend %q) imports sibling backend %q via %q",
				cleanPath,
				ownerTech,
				targetTech,
				importPath,
			)
		}
	}
}

func backendTechFromPath(cleanPath string) string {
	if !strings.HasPrefix(cleanPath, backendsDirPrefix) {
		return ""
	}

	rest := strings.TrimPrefix(cleanPath, backendsDirPrefix)
	tech, _, _ := strings.Cut(rest, "/")

	return tech
}

func backendTechFromImport(importPath string) string {
	rest := strings.TrimPrefix(importPath, backendsImportPrefix)
	tech, _, _ := strings.Cut(rest, "/")

	return tech
}
