package journal

import (
	"maps"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func sampleBaseline() Baseline {
	return Baseline{
		Host:             "card",
		CapturedUTC:      time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC),
		OVSSettings:      map[string]string{"hw-offload": "true"},
		FirmwareState:    map[string]string{"version": "24.40.1000"},
		Capabilities:     map[string]string{"eswitch": "switchdev"},
		LoggerProcessCPU: map[string]float64{"systemd-journald": 1.2},
		Items: map[string]string{
			"mtu_p0": "1500",
			"mtu_p1": "1500",
			"qdisc":  "mq",
		},
	}
}

func TestBaselineIncludesLoggerCPU(t *testing.T) {
	base := sampleBaseline()
	if err := base.Validate(); err != nil {
		t.Fatalf("valid baseline failed: %v", err)
	}

	base.LoggerProcessCPU = nil
	if err := base.Validate(); err == nil {
		t.Fatal("expected baseline without logger CPU to fail")
	}
}

func TestInterruptedRunRestoreReturnsToBaseline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.json")
	base := sampleBaseline()

	jnl, err := New(path, "m31", base)
	if err != nil {
		t.Fatalf("New journal failed: %v", err)
	}

	entries := []struct {
		id  string
		key string
		val string
		old string
	}{
		{id: "mtu-p0", key: "mtu_p0", val: "1600", old: "1500"},
		{id: "mtu-p1", key: "mtu_p1", val: "1600", old: "1500"},
		{id: "qdisc", key: "qdisc", val: "fq", old: "mq"},
	}

	for stopAfter := 1; stopAfter <= len(entries); stopAfter++ {
		state := maps.Clone(base.Items)
		jnl.Entries = nil

		for idx := range stopAfter {
			step := entries[idx]
			if err := jnl.Record(Entry{
				ID:          step.id,
				Host:        "card",
				Action:      step.key + "=" + step.val,
				UndoAction:  step.key + "=" + step.old,
				RecordedUTC: time.Date(2026, 12, 23, 0, 0, idx, 0, time.UTC),
			}); err != nil {
				t.Fatalf("Record %s failed: %v", step.id, err)
			}

			state[step.key] = step.val
			if err := jnl.MarkApplied(step.id); err != nil {
				t.Fatalf("MarkApplied %s failed: %v", step.id, err)
			}
		}

		reloaded, err := Load(path)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}

		order := make([]string, 0, stopAfter)
		undoMap := map[string][2]string{
			"mtu-p0": {"mtu_p0", "1500"},
			"mtu-p1": {"mtu_p1", "1500"},
			"qdisc":  {"qdisc", "mq"},
		}
		if err := reloaded.Restore(func(entry Entry) error {
			order = append(order, entry.ID)
			pair := undoMap[entry.ID]
			state[pair[0]] = pair[1]

			return nil
		}); err != nil {
			t.Fatalf("Restore failed: %v", err)
		}

		if diffs := DiffBaseline(base.Items, state); len(diffs) != 0 {
			t.Fatalf("stopAfter=%d left baseline diffs: %+v", stopAfter, diffs)
		}

		wantOrder := make([]string, 0, stopAfter)
		for idx := stopAfter - 1; idx >= 0; idx-- {
			wantOrder = append(wantOrder, entries[idx].id)
		}

		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("stopAfter=%d restore order = %v, want %v", stopAfter, order, wantOrder)
		}
	}
}
