// Package journal records a full host baseline before any change, persists
// planned mutations to disk before executing them, restores applied entries
// in reverse order, and diffs post-run state against the baseline.
//
// Example:
//
//	Before changing MTU on card port p0, the controller calls Record to
//	save the undo action. If the run crashes, Restore reads the journal
//	and restores p0 in reverse order.
package journal

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

var (
	errEmptyBaseline = errors.New("baseline snapshot cannot be empty")
	errEmptyEntryID  = errors.New("journal entry id is required")
	errEmptyAction   = errors.New("journal entry action and undo action are required")
	errMissingLogger = errors.New("baseline must record logger process CPU")
)

// Baseline stores pre-run state for one host so post-run verification can
// detect leftover changes.
type Baseline struct {
	Host             string             `json:"host"`
	CapturedUTC      time.Time          `json:"captured_utc"`
	OVSSettings      map[string]string  `json:"ovs_settings"`
	FirmwareState    map[string]string  `json:"firmware_state"`
	Capabilities     map[string]string  `json:"capabilities"`
	LoggerProcessCPU map[string]float64 `json:"logger_process_cpu"`
	Items            map[string]string  `json:"items"`
}

// Validate checks that required baseline sections exist before any mutation
// begins.
//
// It requires a host name, at least one baseline item, and at least one
// logger process CPU reading.
//
// Example:
//
//	A baseline missing LoggerProcessCPU returns "baseline must record
//	logger process CPU".
func (b Baseline) Validate() error {
	if strings.TrimSpace(b.Host) == "" || len(b.Items) == 0 {
		return errEmptyBaseline
	}

	if len(b.LoggerProcessCPU) == 0 {
		return errMissingLogger
	}

	return nil
}

// Entry records one planned change and its inverse undo command.
type Entry struct {
	ID          string    `json:"id"`
	Host        string    `json:"host"`
	Action      string    `json:"action"`
	UndoAction  string    `json:"undo_action"`
	RecordedUTC time.Time `json:"recorded_utc"`
	Applied     bool      `json:"applied"`
	Restored    bool      `json:"restored"`
}

// Diff reports one baseline mismatch found during post-run verification.
type Diff struct {
	Key      string `json:"key"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

// Journal persists planned and applied entries to a JSON file on disk.
type Journal struct {
	Path     string   `json:"path"`
	RunLabel string   `json:"run_label"`
	Baseline Baseline `json:"baseline"`
	Entries  []Entry  `json:"entries"`
}

// New creates a validated Journal persisted at path before any change runs.
//
// It verifies baseline completeness and writes the initial JSON file to disk.
//
// Example:
//
//	New writes baseline items and an empty entries slice to journal.json.
func New(path string, runLabel string, baseline Baseline) (*Journal, error) {
	if err := baseline.Validate(); err != nil {
		slog.Error("invalid baseline for journal", "host", baseline.Host, "err", err)

		return nil, err
	}

	journal := &Journal{
		Path:     path,
		RunLabel: runLabel,
		Baseline: baseline,
		Entries:  make([]Entry, 0),
	}
	if err := journal.save(); err != nil {
		return nil, err
	}

	return journal, nil
}

// Load reads an existing journal JSON file so mwan-hwtest restore can finish
// cleanup after a controller crash.
//
// It returns an error when the file cannot be read or decoded.
//
// Example:
//
//	Load restores all recorded entries so Restore can undo un-restored
//	changes in reverse order.
func Load(path string) (*Journal, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Error("failed to read journal file", "path", path, "err", err)

		return nil, fmt.Errorf("read journal %s: %w", path, err)
	}

	var journal Journal
	if err := json.Unmarshal(raw, &journal); err != nil {
		slog.Error("failed to decode journal file", "path", path, "err", err)

		return nil, fmt.Errorf("decode journal %s: %w", path, err)
	}

	journal.Path = path

	return &journal, nil
}

// Record appends a planned change to the journal and saves it to disk before
// the caller executes the change.
//
// It rejects entries missing an ID, action, or undo action.
//
// Example:
//
//	Record writes entry "mtu-p0" with Applied=false before setting MTU.
func (j *Journal) Record(entry Entry) error {
	if strings.TrimSpace(entry.ID) == "" {
		return errEmptyEntryID
	}

	if strings.TrimSpace(entry.Action) == "" || strings.TrimSpace(entry.UndoAction) == "" {
		return errEmptyAction
	}

	entry.Applied = false
	entry.Restored = false
	j.Entries = append(j.Entries, entry)

	return j.save()
}

// MarkApplied marks a previously recorded entry as applied and saves the
// journal to disk.
//
// It updates the matching entry in place when found.
//
// Example:
//
//	After setting MTU succeeds, MarkApplied flips entry "mtu-p0" to
//	Applied=true.
func (j *Journal) MarkApplied(entryID string) error {
	for idx := range j.Entries {
		if j.Entries[idx].ID == entryID {
			j.Entries[idx].Applied = true

			return j.save()
		}
	}

	slog.Warn("journal entry not found for MarkApplied", "id", entryID)

	return fmt.Errorf("%w: %s", errEmptyEntryID, entryID)
}

// Restore runs undoFn for every applied and un-restored entry in reverse
// order and persists progress after each undo step.
//
// It continues restoring remaining entries after a failure and returns the
// first error encountered.
//
// Example:
//
//	If entries ["a", "b"] were applied, Restore calls undoFn for "b"
//	first and then "a".
func (j *Journal) Restore(undoFn func(entry Entry) error) error {
	var firstErr error

	for idx := len(j.Entries) - 1; idx >= 0; idx-- {
		entry := j.Entries[idx]
		if !entry.Applied || entry.Restored {
			continue
		}

		if err := undoFn(entry); err != nil {
			slog.Error("undo entry failed", "id", entry.ID, "err", err)
			if firstErr == nil {
				firstErr = fmt.Errorf("undo %s: %w", entry.ID, err)
			}

			continue
		}

		j.Entries[idx].Restored = true
		if err := j.save(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// DiffBaseline compares post-run items against the saved baseline items and
// returns every differing, missing, or added key in sorted key order.
//
// It returns an empty slice when both maps match identically.
//
// Example:
//
//	When baseline has {"mtu_p0":"1500"} and current has {"mtu_p0":"1600"},
//	DiffBaseline returns [{Key:"mtu_p0",Expected:"1500",Actual:"1600"}].
func DiffBaseline(baseline map[string]string, current map[string]string) []Diff {
	keys := make(map[string]struct{}, len(baseline)+len(current))
	for key := range maps.Keys(baseline) {
		keys[key] = struct{}{}
	}

	for key := range maps.Keys(current) {
		keys[key] = struct{}{}
	}

	sortedKeys := slices.Sorted(maps.Keys(keys))
	diffs := make([]Diff, 0)

	for _, key := range sortedKeys {
		expected := baseline[key]
		actual := current[key]
		if expected != actual {
			diffs = append(diffs, Diff{Key: key, Expected: expected, Actual: actual})
		}
	}

	return diffs
}

func (j *Journal) save() error {
	encoded, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		slog.Error("failed to encode journal", "path", j.Path, "err", err)

		return fmt.Errorf("encode journal %s: %w", j.Path, err)
	}

	const ownerReadWrite = 0o600
	if err := os.WriteFile(j.Path, append(encoded, '\n'), ownerReadWrite); err != nil {
		slog.Error("failed to write journal", "path", j.Path, "err", err)

		return fmt.Errorf("write journal %s: %w", j.Path, err)
	}

	return nil
}
