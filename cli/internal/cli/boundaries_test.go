package cli_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCLIBoundaryForbidsGRPCImports(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read cli package directory: %v", err)
	}

	fset := token.NewFileSet()

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}

		parsed, parseErr := parser.ParseFile(fset, entry.Name(), nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", entry.Name(), parseErr)
		}

		for _, imp := range parsed.Imports {
			pathValue, unquoteErr := strconv.Unquote(imp.Path.Value)
			if unquoteErr != nil {
				t.Fatalf("unquote import %s in %s: %v", imp.Path.Value, entry.Name(), unquoteErr)
			}

			if pathValue == "google.golang.org/grpc" ||
				strings.HasPrefix(pathValue, "google.golang.org/grpc/") {
				t.Errorf(
					"%s imports forbidden gRPC package %q",
					filepath.Base(entry.Name()),
					pathValue,
				)
			}

			if pathValue == "goodkind.io/mwan/cli/internal/grpc" {
				t.Errorf(
					"%s imports forbidden adapter package %q",
					filepath.Base(entry.Name()),
					pathValue,
				)
			}
		}
	}
}
