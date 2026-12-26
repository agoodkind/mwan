package ovsreport

// Tunnel neighbor tests verify parsing of ovs-vswitchd tnl/neigh/show tables,
// rejection of unknown or malformed output, and bounded deadline and response
// size enforcement on the Unix control socket.

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseTunnelNeighbors(t *testing.T) {
	t.Parallel()

	dump := strings.Join(
		[]string{
			"IP                                            MAC                 Bridge",
			"==========================================================================",
			"192.0.2.1                                     02:00:00:00:00:AA   br-underlay",
			"2001:db8::1                                   02:00:00:00:00:BB   br-underlay",
			"198.51.100.2                                  02:00:00:00:00:CC   br-underlay STALE",
		},
		"\n",
	)

	got, err := unmarshalTunnelNeighbors(dump)
	if err != nil {
		t.Fatalf("unmarshalTunnelNeighbors returned unexpected error: %v", err)
	}

	want := map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.1"):   "02:00:00:00:00:aa",
		netip.MustParseAddr("2001:db8::1"): "02:00:00:00:00:bb",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("unmarshalTunnelNeighbors = %v, want %v", got, want)
	}
}

func TestParseTunnelNeighborsEmptyTable(t *testing.T) {
	t.Parallel()

	dump := strings.Join(
		[]string{
			"IP                                            MAC                 Bridge",
			"==========================================================================",
		},
		"\n",
	)

	got, err := unmarshalTunnelNeighbors(dump)
	if err != nil {
		t.Fatalf("empty table returned error: %v", err)
	}

	if len(got) != 0 {
		t.Fatalf("empty table returned %v, want empty map", got)
	}
}

func TestParseTunnelNeighborsRejectsMalformedOutput(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		dump string
	}{
		{
			name: "truncated row",
			dump: "192.0.2.1 02:00:00:00:00:11\n",
		},
		{
			name: "invalid IP",
			dump: "not-an-ip 02:00:00:00:00:11 br0\n",
		},
		{
			name: "invalid MAC",
			dump: "192.0.2.1 not-a-mac br0\n",
		},
		{
			name: "unknown trailing token",
			dump: "192.0.2.1 02:00:00:00:00:11 br0 EXTRA\n",
		},
		{
			name: "too many columns",
			dump: "192.0.2.1 02:00:00:00:00:11 br0 STALE EXTRA\n",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				if _, err := unmarshalTunnelNeighbors(
					tc.dump,
				); !errors.Is(err, errTunnelNeighborFormat) {
					t.Fatalf(
						"unmarshalTunnelNeighbors(%q) err = %v, want errTunnelNeighborFormat",
						tc.dump,
						err,
					)
				}
			},
		)
	}
}

func TestReadTunnelNeighborsControlSocket(t *testing.T) {
	t.Parallel()

	socket := filepath.Join(t.TempDir(), "ovs.ctl")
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

		if req.Method != tunnelNeighborMethod || len(req.Params) != 0 {
			done <- errors.New("unexpected control socket request")

			return
		}

		reply := struct {
			ID     int    `json:"id"`
			Result string `json:"result"`
		}{
			ID: req.ID,
			Result: "IP MAC Bridge\n" +
				"===\n" +
				"192.0.2.1 02:00:00:00:00:99 br0\n",
		}
		done <- json.NewEncoder(conn).Encode(reply)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	got, err := ReadTunnelNeighbors(ctx, socket)
	if err != nil {
		t.Fatalf("ReadTunnelNeighbors error = %v", err)
	}

	if err := <-done; err != nil {
		t.Fatalf("fake server error = %v", err)
	}

	want := map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.1"): "02:00:00:00:00:99",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("ReadTunnelNeighbors = %v, want %v", got, want)
	}
}

func TestReadTunnelNeighborsRequiresDeadlineAndBoundsResponse(t *testing.T) {
	t.Parallel()

	socket := filepath.Join(t.TempDir(), "ovs.ctl")
	if _, err := ReadTunnelNeighbors(t.Context(), socket); !errors.Is(err, errDeadline) {
		t.Fatalf("missing deadline err = %v, want errDeadline", err)
	}

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		var req json.RawMessage
		_ = json.NewDecoder(conn).Decode(&req)

		oversized := strings.Repeat("a", maxControlResponseBytes+1024)
		_ = json.NewEncoder(conn).Encode(
			struct {
				ID     int    `json:"id"`
				Result string `json:"result"`
			}{
				ID:     1,
				Result: oversized,
			},
		)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	if _, err := ReadTunnelNeighbors(ctx, socket); !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("oversized response err = %v, want errResponseTooLarge", err)
	}
}
