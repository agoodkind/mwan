package commandline

import (
	"context"
	"errors"
	"io"
	"testing"

	"goodkind.io/mwan/gateway/networkjson"
)

func TestIfMgrWANStartupNetworkPath(t *testing.T) {
	t.Parallel()

	const customPath = "/etc/mwan/custom-network.json"
	errBootstrap := errors.New("test firewall bootstrap stopped startup")

	tests := []struct {
		name     string
		args     []string
		wantPath string
	}{
		{
			name:     "omitted flag uses default",
			args:     []string{"--role", "wan"},
			wantPath: networkjson.DefaultPath,
		},
		{
			name:     "empty flag uses default",
			args:     []string{"--role", "wan", "--network="},
			wantPath: networkjson.DefaultPath,
		},
		{
			name:     "custom flag uses supplied path",
			args:     []string{"--role", "wan", "--network=" + customPath},
			wantPath: customPath,
		},
	}

	for _, test := range tests {
		run := func(t *testing.T) {
			t.Parallel()

			var bootstrapPath string
			bootstrap := func(_ context.Context, path string) error {
				bootstrapPath = path

				return errBootstrap
			}

			command := newIfMgrCommand(bootstrap)
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs(test.args)
			if err := command.ExecuteContext(t.Context()); !errors.Is(err, errBootstrap) {
				t.Fatalf("ifmgr returned %v, want firewall bootstrap error", err)
			}

			if bootstrapPath != test.wantPath {
				t.Errorf(
					"firewall bootstrap network path = %q, want %q",
					bootstrapPath,
					test.wantPath,
				)
			}
		}
		t.Run(test.name, run)
	}
}
