package cli

// Output formatters render test registries, test descriptions, run results,
// and prove reports as either plain text or JSON.
//
// Example:
//
//	writeList with --json encodes [] when no tests are registered yet, and
//	encodes an array of test metadata objects once tests are added.

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"text/tabwriter"

	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/result"
)

const tablePadding = 2

type listEntry struct {
	Group    string           `json:"group"`
	ID       string           `json:"id"`
	Summary  string           `json:"summary"`
	Requires []lab.Capability `json:"requires,omitempty"`
	MTUs     []int            `json:"mtus,omitempty"`
	Risk     string           `json:"risk,omitempty"`
	Catches  []faultEntry     `json:"catches,omitempty"`
}

type faultEntry struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

func toListEntries(tests []harness.Test) []listEntry {
	entries := make([]listEntry, 0, len(tests))
	for _, test := range tests {
		faults := make([]faultEntry, 0, len(test.Catches))
		for _, item := range test.Catches {
			faults = append(
				faults,
				faultEntry{
					Name:    item.Name(),
					Summary: item.Summary(),
				},
			)
		}

		entries = append(
			entries,
			listEntry{
				Group:    test.Group,
				ID:       test.ID,
				Summary:  test.Summary,
				Requires: test.Requires,
				MTUs:     test.MTUs,
				Risk:     test.Risk,
				Catches:  faults,
			},
		)
	}

	return entries
}

func encodeJSONBytes(out io.Writer, data []byte) error {
	if _, err := out.Write(append(data, '\n')); err != nil {
		slog.Error("write json output failed", "err", err)

		return fmt.Errorf("write json output: %w", err)
	}

	return nil
}

func writeListJSON(out io.Writer, entries []listEntry) error {
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		slog.Error("marshal list json failed", "err", err)

		return fmt.Errorf("marshal list json: %w", err)
	}

	return encodeJSONBytes(out, data)
}

func writeRunsJSON(out io.Writer, runs []result.Run) error {
	data, err := json.MarshalIndent(runs, "", "  ")
	if err != nil {
		slog.Error("marshal runs json failed", "err", err)

		return fmt.Errorf("marshal runs json: %w", err)
	}

	return encodeJSONBytes(out, data)
}

func writeProveJSON(out io.Writer, report result.ProveReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		slog.Error("marshal prove json failed", "err", err)

		return fmt.Errorf("marshal prove json: %w", err)
	}

	return encodeJSONBytes(out, data)
}

func writeLine(out io.Writer, text string) error {
	if _, err := fmt.Fprintln(out, text); err != nil {
		slog.Error("write output line failed", "err", err)

		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

func writeList(out io.Writer, tests []harness.Test, asJSON bool) error {
	if asJSON {
		return writeListJSON(out, toListEntries(tests))
	}

	if len(tests) == 0 {
		return writeLine(out, "No tests registered.")
	}

	writer := tabwriter.NewWriter(out, 0, 0, tablePadding, ' ', 0)
	if err := writeLine(writer, "GROUP\tID\tREQUIRES\tMTUS\tSUMMARY"); err != nil {
		return err
	}

	for _, test := range tests {
		row := fmt.Sprintf(
			"%s\t%s\t%s\t%s\t%s",
			test.Group,
			test.ID,
			formatCapabilities(test.Requires),
			formatMTUs(test.MTUs),
			test.Summary,
		)
		if err := writeLine(writer, row); err != nil {
			return err
		}
	}

	if err := writer.Flush(); err != nil {
		slog.Error("flush list output failed", "err", err)

		return fmt.Errorf("flush list output: %w", err)
	}

	return nil
}

func writeDescribe(out io.Writer, tests []harness.Test, asJSON bool) error {
	if asJSON {
		return writeListJSON(out, toListEntries(tests))
	}

	for index, test := range tests {
		if index > 0 {
			if err := writeLine(out, ""); err != nil {
				return err
			}
		}

		lines := []string{
			test.FullName(),
			"  Summary:  " + test.Summary,
			"  Requires: " + formatCapabilities(test.Requires),
			"  MTUs:     " + formatMTUs(test.MTUs),
		}
		if test.Risk != "" {
			lines = append(lines, "  Risk:     "+test.Risk)
		}

		lines = append(lines, "  Catches:")

		for _, item := range test.Catches {
			lines = append(lines, fmt.Sprintf("    - %s: %s", item.Name(), item.Summary()))
		}

		for _, line := range lines {
			if err := writeLine(out, line); err != nil {
				return err
			}
		}
	}

	return nil
}

func writeRuns(out io.Writer, runs []result.Run, asJSON bool) error {
	if asJSON {
		return writeRunsJSON(out, runs)
	}

	for _, run := range runs {
		if err := writeOneRun(out, run); err != nil {
			return err
		}
	}

	return nil
}

func writeOneRun(out io.Writer, run result.Run) error {
	label := fmt.Sprintf("%s %s", run.Group, run.ID)
	if run.Fault != "" {
		label = fmt.Sprintf("%s (fault=%s)", label, run.Fault)
	}

	lines := []string{
		fmt.Sprintf("%s: verdict=%s state=%s", label, run.Verdict, run.State),
	}
	if run.Detail != "" {
		lines = append(lines, "  detail: "+run.Detail)
	}

	if run.Error != "" {
		lines = append(lines, "  error: "+run.Error)
	}

	for _, chk := range run.Checks {
		lines = append(
			lines,
			fmt.Sprintf(
				"  check %s: verdict=%s state=%s (%s)",
				chk.Name,
				chk.Verdict,
				chk.State,
				chk.Detail,
			),
		)
	}

	for _, line := range lines {
		if err := writeLine(out, line); err != nil {
			return err
		}
	}

	return nil
}

func writeProve(out io.Writer, report result.ProveReport, asJSON bool) error {
	if asJSON {
		return writeProveJSON(out, report)
	}

	status := "FAIL"
	if report.Passed {
		status = "PASS"
	}

	if err := writeLine(
		out,
		fmt.Sprintf("prove %s %s: %s", report.Group, report.ID, status),
	); err != nil {
		return err
	}

	for _, run := range report.Runs {
		if err := writeOneRun(out, run); err != nil {
			return err
		}
	}

	return nil
}

func formatCapabilities(caps []lab.Capability) string {
	if len(caps) == 0 {
		return "-"
	}

	parts := make([]string, 0, len(caps))
	for _, capability := range caps {
		parts = append(parts, string(capability))
	}

	return strings.Join(parts, ",")
}

func formatMTUs(mtus []int) string {
	if len(mtus) == 0 {
		return "-"
	}

	parts := make([]string, 0, len(mtus))
	for _, mtu := range mtus {
		parts = append(parts, strconv.Itoa(mtu))
	}

	return strings.Join(parts, ",")
}
