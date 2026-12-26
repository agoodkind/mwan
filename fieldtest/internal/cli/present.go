package cli

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const binaryName = "mwan-fieldtest"

// OutputFormat identifies the presentation format
// selected for mwan-fieldtest command output.
type OutputFormat string

const (
	// FormatText renders human-readable output.
	FormatText OutputFormat = "text"
	// FormatJSON renders indented JSON output.
	FormatJSON OutputFormat = "json"
	// FormatCSV renders comma-separated tabular output.
	FormatCSV OutputFormat = "csv"
	// FormatTSV renders tab-separated tabular output.
	FormatTSV OutputFormat = "tsv"
)

var (
	errConflictingOutputFlags = errors.New(
		"--json cannot be combined with a non-json --output format",
	)
	errInvalidOutputFormat = errors.New("unsupported output format")
	errTabularUnsupported  = errors.New("tabular output is not supported for this command")
)

// Presentable renders a structured CLI response
// as human-readable text.
type Presentable interface {
	WriteText(writer io.Writer, logger *slog.Logger) error
}

// Tabular exposes column headers and string rows
// for CSV and TSV presentation.
type Tabular interface {
	TableHeaders() []string
	TableRows() [][]string
}

// Presenter writes structured command outputs in
// text, JSON, CSV, or TSV format through one
// central output path.
type Presenter struct {
	format OutputFormat
	logger *slog.Logger
}

func newPresenter(format OutputFormat, logger *slog.Logger) *Presenter {
	return &Presenter{
		format: format,
		logger: logger,
	}
}

func resolveOutputFormat(
	rawOutput string,
	outputChanged bool,
	asJSON bool,
	logger *slog.Logger,
) (OutputFormat, error) {
	if asJSON {
		if outputChanged && rawOutput != string(FormatJSON) {
			logger.Error(
				"conflicting output format flags",
				"output",
				rawOutput,
				"json",
				asJSON,
				"err",
				errConflictingOutputFlags,
			)

			return "", fmt.Errorf("%w: --output=%s", errConflictingOutputFlags, rawOutput)
		}

		return FormatJSON, nil
	}

	switch OutputFormat(rawOutput) {
	case FormatText, FormatJSON, FormatCSV, FormatTSV:
		return OutputFormat(rawOutput), nil
	default:
		logger.Error("invalid output format", "output", rawOutput, "err", errInvalidOutputFormat)

		return "", fmt.Errorf(
			"%w: %q (expected text, json, csv, or tsv)",
			errInvalidOutputFormat,
			rawOutput,
		)
	}
}

// Present writes value to out in the configured
// output format.
//
// What it does:
//  1. Encodes value as two-space indented JSON
//     when format is FormatJSON.
//  2. Encodes Tabular headers and rows with
//     encoding/csv when format is FormatCSV or
//     FormatTSV.
//  3. Calls value.WriteText when format is
//     FormatText.
//
// Example:
//
//	{
//	  "binary": "mwan-fieldtest",
//	  "version": "dev",
//	  "commit": "unknown"
//	}
func (p *Presenter) Present(out io.Writer, value Presentable) error {
	switch p.format {
	case FormatJSON:
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(value); err != nil {
			p.logger.Error("encode JSON output failed", "err", err)

			return fmt.Errorf("encode JSON output: %w", err)
		}

		return nil
	case FormatCSV:
		return p.writeDelimited(out, value, ',')
	case FormatTSV:
		return p.writeDelimited(out, value, '\t')
	case FormatText:
		if err := value.WriteText(out, p.logger); err != nil {
			p.logger.Error("write text output failed", "err", err)

			return fmt.Errorf("write text output: %w", err)
		}

		return nil
	default:
		p.logger.Error(
			"unsupported presenter format",
			"format",
			p.format,
			"err",
			errInvalidOutputFormat,
		)

		return fmt.Errorf("%w: %q", errInvalidOutputFormat, p.format)
	}
}

func (p *Presenter) setFormat(format OutputFormat) {
	p.format = format
}

func (p *Presenter) writeDelimited(
	out io.Writer,
	value Presentable,
	comma rune,
) error {
	tabular, ok := value.(Tabular)
	if !ok {
		p.logger.Error(
			"value does not implement Tabular",
			"format",
			p.format,
			"err",
			errTabularUnsupported,
		)

		return errTabularUnsupported
	}

	writer := csv.NewWriter(out)
	writer.Comma = comma

	if err := writer.Write(tabular.TableHeaders()); err != nil {
		p.logger.Error("write table header failed", "err", err)

		return fmt.Errorf("write table header: %w", err)
	}

	for _, row := range tabular.TableRows() {
		if err := writer.Write(row); err != nil {
			p.logger.Error("write table row failed", "err", err)

			return fmt.Errorf("write table row: %w", err)
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		p.logger.Error("flush tabular output failed", "err", err)

		return fmt.Errorf("flush tabular output: %w", err)
	}

	return nil
}

// VersionInfo is the structured output of the
// version subcommand.
type VersionInfo struct {
	Binary  string `json:"binary"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

// WriteText formats the build identity line to
// writer.
//
// What it does:
//  1. Writes the binary name, version, and
//     commit hash on a single line.
//
// Example:
//
//	mwan-fieldtest dev (unknown)
func (v VersionInfo) WriteText(writer io.Writer, logger *slog.Logger) error {
	if _, err := fmt.Fprintf(writer, "%s %s (%s)\n", v.Binary, v.Version, v.Commit); err != nil {
		logger.Error("write version output failed", "err", err)

		return fmt.Errorf("write version output: %w", err)
	}

	return nil
}

// TableHeaders returns the column names for
// tabular version output.
//
// What it does:
//  1. Returns the fixed binary, version, and
//     commit header labels.
//
// Example:
//
//	binary,version,commit
func (VersionInfo) TableHeaders() []string {
	return []string{"binary", "version", "commit"}
}

// TableRows returns one row containing the
// binary identity values.
//
// What it does:
//  1. Returns a single-row slice with Binary,
//     Version, and Commit.
//
// Example:
//
//	mwan-fieldtest,dev,unknown
func (v VersionInfo) TableRows() [][]string {
	return [][]string{{v.Binary, v.Version, v.Commit}}
}

// TestSummary describes one registered hardware
// test for CLI listing output.
type TestSummary struct {
	ID          string `json:"id"`
	Summary     string `json:"summary"`
	MTUs        []int  `json:"mtus"`
	SkipGateway bool   `json:"skip_gateway"`
}

// TestList is the structured output of the list
// subcommand.
type TestList struct {
	Tests []TestSummary `json:"tests"`
}

func newTestList(cases []runner.Test) TestList {
	items := make([]TestSummary, 0, len(cases))
	for _, testCase := range cases {
		mtus := make([]int, len(testCase.MTUs))
		copy(mtus, testCase.MTUs)
		items = append(
			items,
			TestSummary{
				ID:          testCase.ID,
				Summary:     testCase.Summary,
				MTUs:        mtus,
				SkipGateway: testCase.SkipGateway,
			},
		)
	}

	return TestList{Tests: items}
}

// WriteText formats the test catalog as
// tab-separated lines on writer.
//
// What it does:
//  1. Iterates over Tests in display order and
//     writes each test ID and summary separated
//     by a tab character.
//
// Example:
//
//	bf2-clean-restart	Restart mwan-daemon cleanly
func (l TestList) WriteText(writer io.Writer, logger *slog.Logger) error {
	for _, item := range l.Tests {
		if _, err := fmt.Fprintf(writer, "%s\t%s\n", item.ID, item.Summary); err != nil {
			logger.Error("write test list failed", "err", err)

			return fmt.Errorf("write test list: %w", err)
		}
	}

	return nil
}

// TableHeaders returns the column names for
// tabular test list output.
//
// What it does:
//  1. Returns id, summary, mtus, and
//     skip_gateway column labels.
//
// Example:
//
//	id,summary,mtus,skip_gateway
func (TestList) TableHeaders() []string {
	return []string{"id", "summary", "mtus", "skip_gateway"}
}

// TableRows returns one row per registered test.
//
// What it does:
//  1. Formats each test's ID, summary, comma-joined
//     MTU list, and skip_gateway flag into a row.
//
// Example:
//
//	bf2-clean-restart,"Restart mwan-daemon cleanly","1500,1600",false
func (l TestList) TableRows() [][]string {
	rows := make([][]string, 0, len(l.Tests))
	for _, item := range l.Tests {
		rows = append(
			rows,
			[]string{
				item.ID,
				item.Summary,
				joinMTUs(item.MTUs),
				strconv.FormatBool(item.SkipGateway),
			},
		)
	}

	return rows
}

func joinMTUs(mtus []int) string {
	parts := make([]string, len(mtus))
	for idx, mtu := range mtus {
		parts[idx] = strconv.Itoa(mtu)
	}

	return strings.Join(parts, ",")
}
