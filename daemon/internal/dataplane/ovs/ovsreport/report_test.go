package ovsreport

// Forwarding reports combine switch counters with the rules in the network document.
// A fake Unix socket reproduces an older OVS reply that provides totals but
// omits offload counts. An older switch can report seven packets for a rule while
// marking its forwarding status unavailable.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestReportedForwarding(t *testing.T) {
	for _, test := range []struct{ total, offload, want string }{
		{"12", "0", "software"},
		{"12", "12", "hardware"},
		{"12", "1", "mixed"},
		{"0", "0", "unobserved"},
		{"18446744073709551615", "0", "unavailable"},
		{"12", "18446744073709551615", "unavailable"},
	} {
		line := fmt.Sprintf(
			"duration=2s, n_packets=%s, n_bytes=800, n_offload_packets=%s, n_offload_bytes=0, ip,actions=output:2",
			test.total,
			test.offload,
		)
		rules, err := unmarshalRules(line)
		if err != nil || len(rules) != 1 || rules[0].Forwarding != test.want {
			t.Fatalf("parse(%q) = %v, %v, want %s", line, rules, err, test.want)
		}
	}

	// OVS can report total counters without per-rule offload counters.
	rules, err := unmarshalRules(
		"cookie=0x0, duration=2317.331s, table=0, n_packets=467913, " +
			"n_bytes=42710930, idle_age=1179, priority=300,tcp6,in_port=2," +
			"ipv6_src=fd12:3456:789a::/48,tp_src=0x1388/0xfffc actions=ct(table=1,zone=1)",
	)
	if err != nil || len(rules) != 1 || rules[0].Forwarding != "unavailable" {
		t.Fatalf("missing offload counter: %v, %v", rules, err)
	}
}

func TestReadOlderSwitch(t *testing.T) {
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
			conn, err := listener.Accept()
			if err != nil {
				done <- err

				return
			}

			var request struct{ Params []string }
			err = json.NewDecoder(conn).Decode(&request)
			if err == nil {
				switch {
				case attempt == 0 && slices.Equal(
					request.Params,
					[]string{"--offload-stats", "br0"},
				):
					err = json.NewEncoder(conn).Encode(map[string]any{
						"id":    1,
						"error": `"bridge/dump-flows" command takes at most 1 arguments`,
					})
				case attempt == 1 && slices.Equal(request.Params, []string{"br0"}):
					dump := fmt.Sprintf(
						"cookie=%#x, n_packets=7, n_bytes=42,actions=drop\n"+
							"cookie=%#x, n_packets=9, n_bytes=74,actions=drop\n"+
							"cookie=0x4321, n_packets=1, actions=drop",
						settings.OpenFlow.Flows[0].Cookie(),
						ovsconfig.FlowCookiePrefix,
					)
					err = json.NewEncoder(conn).Encode(
						struct {
							ID     int    `json:"id"`
							Result string `json:"result"`
						}{
							1,
							dump,
						},
					)
				default:
					err = fmt.Errorf("unexpected request %v", request.Params)
				}
			}

			conn.Close()
			if err != nil {
				done <- err

				return
			}
		}

		done <- nil
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	rules, err := Read(ctx, socket, settings)
	if err != nil {
		t.Fatal(err)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if len(rules) != 3 {
		t.Fatalf("unexpected rules: %+v", rules)
	}

	active, missing, generated := rules[0], rules[1], rules[2]
	if active.Name != "active" || active.Forwarding != "unavailable" || active.Offloaded != nil {
		t.Fatalf("unexpected hardware evidence: %+v", active)
	}

	if active.Packets == nil || *active.Packets != 7 {
		t.Fatalf("unexpected total: %+v", active)
	}

	if missing.Name != "missing" || missing.Forwarding != "unavailable" || missing.Packets != nil {
		t.Fatalf("unexpected missing rule: %+v", missing)
	}

	if generated.Name != "generated:table=0" || generated.Forwarding != "unavailable" ||
		generated.Packets == nil || *generated.Packets != 9 || generated.Offloaded != nil ||
		generated.Definition == "" {
		t.Fatalf("unexpected generated rule: %+v", generated)
	}
}

func TestReadAppendsGeneratedFlowsAfterConfiguredRules(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "ovs.ctl")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	settings := ovsconfig.Config{
		Bridge: "br0",
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{{Name: "first"}, {Name: "second"}},
		},
	}

	genLine254 := fmt.Sprintf(
		"cookie=%#x, table_id=254, duration=4s, n_packets=40, n_bytes=2560, "+
			"n_offload_packets=40, n_offload_bytes=2560, priority=200,ipv6,actions=resubmit(,0)",
		ovsconfig.FlowCookiePrefix,
	)
	genLine253 := fmt.Sprintf(
		"cookie=%#x, duration=4s, table=253, n_packets=10, n_bytes=640, "+
			"n_offload_packets=6, n_offload_bytes=384, priority=100,ip,actions=output:3",
		ovsconfig.FlowCookiePrefix,
	)
	firstLine := fmt.Sprintf(
		"cookie=%#x, duration=4s, table=0, n_packets=12, n_bytes=768, "+
			"n_offload_packets=0, n_offload_bytes=0, priority=150,ip,actions=resubmit(,253)",
		settings.OpenFlow.Flows[0].Cookie(),
	)

	done := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr

			return
		}
		defer conn.Close()

		var request struct{ Params []string }
		if decodeErr := json.NewDecoder(conn).Decode(&request); decodeErr != nil {
			done <- decodeErr

			return
		}

		if !slices.Equal(request.Params, []string{"--offload-stats", "br0"}) {
			done <- fmt.Errorf("unexpected params %v", request.Params)

			return
		}

		dump := strings.Join(
			[]string{
				genLine254,
				firstLine,
				"cookie=0x1234, duration=4s, table=9, n_packets=5, n_bytes=300, " +
					"n_offload_packets=0, n_offload_bytes=0, actions=drop",
				genLine253,
			},
			"\n",
		)
		done <- json.NewEncoder(conn).Encode(
			struct {
				ID     int    `json:"id"`
				Result string `json:"result"`
			}{
				ID:     1,
				Result: dump,
			},
		)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	rules, err := Read(ctx, socket, settings)
	if err != nil {
		t.Fatal(err)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if len(rules) != 4 {
		t.Fatalf("len(rules) = %d, want 4: %+v", len(rules), rules)
	}

	if rules[0].Name != "first" || rules[0].Forwarding != "software" ||
		rules[0].Packets == nil || *rules[0].Packets != 12 ||
		rules[0].Offloaded == nil || *rules[0].Offloaded != 0 ||
		rules[0].Definition != firstLine {
		t.Fatalf("unexpected first configured rule: %+v", rules[0])
	}

	if rules[1].Name != "second" || rules[1].Forwarding != "unavailable" ||
		rules[1].Packets != nil || rules[1].Offloaded != nil {
		t.Fatalf("unexpected second configured rule: %+v", rules[1])
	}

	if rules[2].Name != "generated:table=254" || rules[2].Forwarding != "hardware" ||
		rules[2].Packets == nil || *rules[2].Packets != 40 ||
		rules[2].Offloaded == nil || *rules[2].Offloaded != 40 ||
		rules[2].Definition != genLine254 {
		t.Fatalf("unexpected first generated rule: %+v", rules[2])
	}

	if rules[3].Name != "generated:table=253" || rules[3].Forwarding != "mixed" ||
		rules[3].Packets == nil || *rules[3].Packets != 10 ||
		rules[3].Offloaded == nil || *rules[3].Offloaded != 6 ||
		rules[3].Definition != genLine253 {
		t.Fatalf("unexpected second generated rule: %+v", rules[3])
	}
}

func TestCancelledCounterRead(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "ovs.ctl")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := dumpRules(ctx, socket, []string{"br0"})
		done <- err
	}()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var request json.RawMessage
	if err := json.NewDecoder(conn).Decode(&request); err != nil {
		t.Fatal(err)
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled report returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("report did not stop after cancellation")
	}
}
