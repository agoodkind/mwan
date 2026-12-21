//go:build linux && (firewall || protocol || systemd)

package testenv

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

const BinaryBuildTimeout = 5 * time.Minute

var testBinary struct {
	build sync.Once
	dir   string
	err   error
}

var cliBinary struct {
	build sync.Once
	dir   string
	err   error
}

func BuildTestBinary(t *testing.T) string {
	t.Helper()
	testBinary.build.Do(func() {
		testBinary.dir, testBinary.err = os.MkdirTemp("", "mwan-test-binary-")
		if testBinary.err != nil {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), BinaryBuildTimeout)
		defer cancel()
		path := filepath.Join(testBinary.dir, "mwan-daemon")
		build := exec.CommandContext(
			ctx,
			"go",
			"build",
			"-o",
			path,
			"goodkind.io/mwan/daemon/cmd/mwan-daemon",
		)
		if output, err := build.CombinedOutput(); err != nil {
			testBinary.err = fmt.Errorf("go build mwan-daemon: %w\n%s", err, output)
		}
	})
	if testBinary.err != nil {
		t.Fatal(testBinary.err)
	}

	return filepath.Join(testBinary.dir, "mwan-daemon")
}

func BuildCLIBinary(t *testing.T) string {
	t.Helper()
	cliBinary.build.Do(func() {
		cliBinary.dir, cliBinary.err = os.MkdirTemp("", "mwan-cli-binary-")
		if cliBinary.err != nil {
			return
		}

		_, currentFile, _, ok := runtime.Caller(0)
		if !ok {
			cliBinary.err = errors.New("resolve testenv source path")
			return
		}
		cliDir := filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "..", "cli")

		ctx, cancel := context.WithTimeout(context.Background(), BinaryBuildTimeout)
		defer cancel()
		path := filepath.Join(cliBinary.dir, "mwan-cli")
		build := exec.CommandContext(
			ctx,
			"go",
			"build",
			"-o",
			path,
			"goodkind.io/mwan/cli/cmd/mwan-cli",
		)
		build.Dir = cliDir
		build.Env = append(os.Environ(), "GOWORK="+filepath.Join(cliDir, "go.work"))
		if output, err := build.CombinedOutput(); err != nil {
			cliBinary.err = fmt.Errorf("go build mwan-cli: %w\n%s", err, output)
		}
	})
	if cliBinary.err != nil {
		t.Fatal(cliBinary.err)
	}

	return filepath.Join(cliBinary.dir, "mwan-cli")
}

func RemoveTestBinary() error {
	var errs []error
	if testBinary.dir != "" {
		if err := os.RemoveAll(testBinary.dir); err != nil {
			errs = append(errs, err)
		}
	}
	if cliBinary.dir != "" {
		if err := os.RemoveAll(cliBinary.dir); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
