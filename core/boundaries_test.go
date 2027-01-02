package core_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var forbiddenCorePrefixes = []string{
	"goodkind.io/mwan/daemon",
	"os/exec",
	"github.com/spf13/cobra",
	"github.com/vishvananda/netlink",
	"github.com/mdlayher/netlink",
	"github.com/google/nftables",
	"github.com/ovn-kubernetes/libovsdb",
	"antrea.io/libOpenflow",
	"github.com/osrg/gobgp/v4",
	"github.com/cilium/ebpf",
	"github.com/insomniacslk/dhcp",
	"github.com/mdlayher/ndp",
	"github.com/mdlayher/packet",
	"github.com/godbus/dbus/v5",
	"google.golang.org/grpc",
	"github.com/coreos/go-systemd/v22",
	"github.com/ti-mo/conntrack",
	"github.com/fsnotify/fsnotify",
}

func TestCoreModuleImportBoundaries(t *testing.T) {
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

			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)

				return nil
			}

			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					t.Errorf("unquote import in %s: %v", path, unquoteErr)

					continue
				}

				if isForbiddenCoreImport(importPath) {
					t.Errorf("%s imports forbidden package %q", path, importPath)
				}
			}

			return nil
		},
	)
	if err != nil {
		t.Fatalf("walk core module: %v", err)
	}
}

func isForbiddenCoreImport(importPath string) bool {
	if importPath == "C" {
		return true
	}

	for _, prefix := range forbiddenCorePrefixes {
		if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
			return true
		}
	}

	return false
}
