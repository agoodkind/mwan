//go:build systemd

package systemd_test

import (
	"fmt"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	code := m.Run()
	if err := testenv.RemoveTestBinary(); err != nil {
		fmt.Fprintf(os.Stderr, "remove test binary: %v\n", err)
		code = 1
	}
	os.Exit(code)
}
