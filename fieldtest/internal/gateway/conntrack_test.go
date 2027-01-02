package gateway

// A missing or repeated switch total would
// invalidate a hardware capacity measurement.
// The parser must also ignore per-queue rows.

import (
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestParseConntrackCounts(t *testing.T) {
	t.Parallel()

	const (
		header  = "HW Offload stats:\n"
		pending = "     Total                 Enqueued offloads:       0\n"
		both    = "     Total             CT bi-dir Connections:   65536\n"
		queues  = "     [  0]                 Enqueued offloads:      20\n" +
			"     [  0]             CT bi-dir Connections:     126\n"
	)

	stats := header + pending + "Total   Inserted offloads: 393310\n" + both + queues
	got, err := parseConntrackCounts("65537\n", stats)
	want := runner.CTCounts{Active: 65537, Both: 65536, Pending: 0}
	if err != nil || got != want {
		t.Fatalf("counts = %+v, error = %v, want %+v", got, err, want)
	}

	got, err = parseConntrackCounts(
		"0",
		"Total CT bi-dir Connections: 0\nTotal\tEnqueued offloads: 7",
	)
	if err != nil || got != (runner.CTCounts{Pending: 7}) {
		t.Fatalf("counts = %+v, error = %v, want seven pending operations", got, err)
	}

	for _, tc := range []struct {
		name   string
		active string
		stats  string
	}{
		{"missing active", "", stats},
		{"negative active", "-1", stats},
		{"duplicate active", "1\n1", stats},
		{"overflow active", "18446744073709551615", stats},
		{"missing pending", "1", both + queues},
		{"missing both", "1", pending + queues},
		{"duplicate pending", "1", stats + pending},
		{"duplicate both", "1", stats + both},
		{"invalid pending", "1", both + "Total Enqueued offloads: 4 more"},
		{"negative both", "1", pending + "Total CT bi-dir Connections: -1"},
		{"empty both", "1", pending + "Total CT bi-dir Connections:"},
		{"malformed row", "1", stats + "Total CT bi-dir Connections"},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				values, err := parseConntrackCounts(tc.active, tc.stats)
				if !errors.Is(err, errInvalidObservation) || values != (runner.CTCounts{}) {
					t.Fatalf("counts = %+v, error = %v, want invalid observation", values, err)
				}
			},
		)
	}
}
