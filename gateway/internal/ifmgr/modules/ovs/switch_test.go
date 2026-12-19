package ovs

// A fake OVSDB record supplies DOCA settings. The tests check whether
// readiness calls the injected multiport check and returns its errors.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ovn-kubernetes/libovsdb/client"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

type readinessDatabase struct {
	client.Client
	settings map[string]string
}

func (db readinessDatabase) List(_ context.Context, result any) error {
	rows := result.(*[]switchRow)
	*rows = []switchRow{
		{DatapathTypes: []string{"netdev", "doca"}, OtherConfig: db.settings},
	}

	return nil
}

func TestReadSwitchDOCAReadiness(t *testing.T) {
	const udpKey = "hw-offload-ct-unidir-udp-enabled"

	physicalPortErr := errors.New("physical port required")
	runtimeMultiportErr := errors.New("runtime multiport check failed")

	for _, test := range []struct {
		name         string
		datapath     string
		offload      string
		udp          string
		docaInit     string
		hwOffload    string
		multiportErr error
		want         error
		wantKey      string
		wantCheck    bool
	}{
		{
			name:     "datapath rejects mixed case UDP true",
			datapath: "doca",
			offload:  "none",
			udp:      "True",
			want:     errUnidirectionalUDP,
		},
		{
			name:     "offload rejects uppercase UDP true",
			datapath: "netdev",
			offload:  "doca",
			udp:      "TRUE",
			want:     errUnidirectionalUDP,
		},
		{
			name:      "datapath accepts false UDP and mixed case required values",
			datapath:  "doca",
			offload:   "none",
			udp:       "False",
			docaInit:  "True",
			hwOffload: "TRUE",
			wantCheck: true,
		},
		{
			name:      "offload accepts absent UDP",
			datapath:  "netdev",
			offload:   "doca",
			docaInit:  "true",
			hwOffload: "true",
			wantCheck: true,
		},
		{
			name:      "Go-only UDP truth spelling does not enable UDP",
			datapath:  "doca",
			offload:   "none",
			udp:       "1",
			docaInit:  "true",
			hwOffload: "true",
			wantCheck: true,
		},
		{
			name:      "datapath requires doca-init",
			datapath:  "doca",
			offload:   "none",
			docaInit:  "FALSE",
			hwOffload: "true",
			want:      errDOCASettings,
			wantKey:   "doca-init",
		},
		{
			name:     "offload requires hw-offload",
			datapath: "netdev",
			offload:  "doca",
			docaInit: "true",
			want:     errDOCASettings,
			wantKey:  "hw-offload",
		},
		{
			name:      "Go-only required truth spelling fails",
			datapath:  "doca",
			offload:   "doca",
			docaInit:  "true",
			hwOffload: "t",
			want:      errDOCASettings,
			wantKey:   "hw-offload",
		},
		{
			name:         "datapath requires a physical port",
			datapath:     "doca",
			offload:      "none",
			docaInit:     "true",
			hwOffload:    "true",
			multiportErr: physicalPortErr,
			want:         physicalPortErr,
			wantCheck:    true,
		},
		{
			name:         "offload requires runtime multiport",
			datapath:     "netdev",
			offload:      "doca",
			docaInit:     "true",
			hwOffload:    "true",
			multiportErr: runtimeMultiportErr,
			want:         runtimeMultiportErr,
			wantCheck:    true,
		},
		{
			name:         "both selectors require runtime multiport",
			datapath:     "doca",
			offload:      "doca",
			docaInit:     "true",
			hwOffload:    "true",
			multiportErr: runtimeMultiportErr,
			want:         runtimeMultiportErr,
			wantCheck:    true,
		},
		{
			name:         "datapath requires runtime multiport",
			datapath:     "doca",
			offload:      "none",
			docaInit:     "true",
			hwOffload:    "true",
			multiportErr: runtimeMultiportErr,
			want:         runtimeMultiportErr,
			wantCheck:    true,
		},
		{
			name:     "software skips DOCA requirements",
			datapath: "netdev",
			offload:  "none",
			udp:      "true",
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				settings := make(map[string]string)

				for key, value := range map[string]string{
					udpKey:       test.udp,
					"doca-init":  test.docaInit,
					"hw-offload": test.hwOffload,
				} {
					if value != "" {
						settings[key] = value
					}
				}

				database := databaseClient{Client: readinessDatabase{settings: settings}}
				config := ovsconfig.Config{DatapathType: test.datapath, Offload: test.offload}
				checked := false
				_, err := readSwitch(
					t.Context(),
					database,
					config,
					func(context.Context, []ovsconfig.Port) error {
						checked = true

						return test.multiportErr
					},
				)
				if !errors.Is(err, test.want) {
					t.Fatalf("switch readiness: got %v, want %v", err, test.want)
				}

				if test.wantKey != "" && !strings.Contains(err.Error(), test.wantKey+"=true") {
					t.Errorf("switch readiness error does not identify %s: %v", test.wantKey, err)
				}

				if checked != test.wantCheck {
					t.Errorf("called multiport check = %t, want %t", checked, test.wantCheck)
				}
			},
		)
	}
}
