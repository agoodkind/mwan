package gateway

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestTestBridgeCheckPorts(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)
	networkJSON := []byte(
		`{
		"ietf-interfaces:interfaces": {
			"goodkind-mwan-steering:ovs": {
				"bridge": "br-test",
				"port": [{"name": "p0"}, {"name": "p1"}]
			}
		}
	}`,
	)

	bridge, err := parseTestBridge(networkJSON, logger)
	if err != nil {
		t.Fatalf("parseTestBridge: %v", err)
	}

	tests := []struct {
		name    string
		bridges map[string][]string
		want    string
	}{
		{"no bridges", nil, ""},
		{"test bridge already exists", map[string][]string{"br-test": {"p0", "p1"}}, ""},
		{"other bridge uses other ports", map[string][]string{"br-other": {"p2"}}, ""},
		{
			"other bridges use both ports",
			map[string][]string{"br-a": {"p1"}, "br-b": {"p0", "p2"}},
			"p0 is in br-b, p1 is in br-a",
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := bridge.checkPorts(tc.bridges, logger)
				if tc.want == "" {
					if err != nil {
						t.Fatalf("checkPorts: %v", err)
					}

					return
				}

				if !errors.Is(err, errPortInUseByOVS) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("checkPorts = %v, want %q", err, tc.want)
				}
			},
		)
	}
}

func TestParseTestBridgeRejectsMissingBridge(t *testing.T) {
	t.Parallel()

	_, err := parseTestBridge([]byte(`{}`), slog.New(slog.DiscardHandler))
	if !errors.Is(err, errBridgeMissing) {
		t.Fatalf("parseTestBridge = %v, want %v", err, errBridgeMissing)
	}
}
