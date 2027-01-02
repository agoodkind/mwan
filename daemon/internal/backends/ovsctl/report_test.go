package ovsctl_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/daemon/internal/backends/ovsctl"
)

func TestReadRulesOlderSwitchFallback(t *testing.T) {
	t.Parallel()

	socket := filepath.Join(t.TempDir(), "ovs.ctl")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	settings := ovsconfig.Config{
		Bridge: "br0",
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{{Name: "active"}, {Name: "missing"}},
		},
	}

	done := make(chan error, 1)
	go func() {
		for attempt := range 2 {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				done <- acceptErr

				return
			}

			var request struct{ Params []string }
			decodeErr := json.NewDecoder(conn).Decode(&request)
			if decodeErr == nil {
				switch {
				case attempt == 0 && slices.Equal(
					request.Params,
					[]string{"--offload-stats", "br0"},
				):
					decodeErr = json.NewEncoder(conn).Encode(map[string]any{
						"id":    1,
						"error": `"bridge/dump-flows" command takes at most 1 arguments`,
					})
				case attempt == 1 && slices.Equal(request.Params, []string{"br0"}):
					dump := fmt.Sprintf(
						"cookie=%#x, n_packets=7, n_bytes=42,actions=drop\n"+
							"cookie=%#x, n_packets=9, n_bytes=74,actions=drop",
						settings.OpenFlow.Flows[0].Cookie(),
						ovsconfig.FlowCookiePrefix,
					)
					decodeErr = json.NewEncoder(conn).Encode(
						struct {
							ID     int    `json:"id"`
							Result string `json:"result"`
						}{
							1,
							dump,
						},
					)
				default:
					decodeErr = fmt.Errorf("unexpected request %v", request.Params)
				}
			}

			_ = conn.Close()
			if decodeErr != nil {
				done <- decodeErr

				return
			}
		}

		done <- nil
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	rules, err := ovsctl.ReadRules(ctx, socket, settings)
	if err != nil {
		t.Fatal(err)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if len(rules) != 3 || rules[0].Name != "active" || rules[1].Name != "missing" ||
		rules[2].Name != "generated:table=0" {
		t.Fatalf("unexpected rules: %+v", rules)
	}
}

func TestReadTunnelNeighborsControlSocket(t *testing.T) {
	t.Parallel()

	socket := filepath.Join(t.TempDir(), "ovs.ctl")
	if _, err := ovsctl.ReadTunnelNeighbors(
		t.Context(),
		socket,
	); !errors.Is(err, ovsctl.ErrDeadlineRequired) {
		t.Fatalf("missing deadline err = %v, want ErrDeadlineRequired", err)
	}

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr

			return
		}
		defer conn.Close()

		var req struct {
			Method string   `json:"method"`
			Params []string `json:"params"`
			ID     int      `json:"id"`
		}
		if decodeErr := json.NewDecoder(conn).Decode(&req); decodeErr != nil {
			done <- decodeErr

			return
		}

		if req.Method != "tnl/neigh/show" || len(req.Params) != 0 {
			done <- errors.New("unexpected control socket request")

			return
		}

		done <- json.NewEncoder(conn).Encode(
			struct {
				ID     int    `json:"id"`
				Result string `json:"result"`
			}{
				ID: req.ID,
				Result: strings.Join(
					[]string{"IP MAC Bridge", "===", "192.0.2.1 02:00:00:00:00:99 br0"},
					"\n",
				),
			},
		)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	got, err := ovsctl.ReadTunnelNeighbors(ctx, socket)
	if err != nil {
		t.Fatalf("ReadTunnelNeighbors: %v", err)
	}

	if err := <-done; err != nil {
		t.Fatalf("fake server: %v", err)
	}

	want := map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.1"): "02:00:00:00:00:99",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("ReadTunnelNeighbors = %v, want %v", got, want)
	}
}
