package ovspatch_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOVSPatchBoundaryForbidsExecAndOSAdapterImports(t *testing.T) {
	t.Parallel()

	forbidden := map[string]bool{
		"os":                       true,
		"os/exec":                  true,
		"golang.org/x/sys/execabs": true,
		"goodkind.io/mwan/packaging/internal/exec": true,
		"goodkind.io/mwan/packaging/internal/fs":   true,
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read ovspatch package directory: %v", err)
	}

	fset := token.NewFileSet()

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		parsed, parseErr := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}

		for _, imp := range parsed.Imports {
			pathValue, unquoteErr := strconv.Unquote(imp.Path.Value)
			if unquoteErr != nil {
				t.Fatalf("unquote import %s in %s: %v", imp.Path.Value, name, unquoteErr)
			}

			if forbidden[pathValue] {
				t.Errorf("%s imports forbidden package %q", filepath.Base(name), pathValue)
			}
		}
	}
}
