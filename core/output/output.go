// Package output renders structured command results as
// plain text, indented JSON, CSV, or TSV without any
// CLI flag library dependency.
//
// Example:
//
//	Format: json
//	Output: {"version": "1.0.0", "build": "abc"}
package output

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

const (
	// OutputFlagName is the persistent root flag that
	// chooses the output encoding (text, json, csv,
	// or tsv).
	OutputFlagName = "output"
	// JSONFlagName is the shorthand root flag for
	// --output json.
	JSONFlagName = "json"
)

// Format identifies the output encoding for structured
// command results.
type Format string

const (
	// FormatText writes human-readable plain text.
	FormatText Format = "text"
	// FormatJSON writes indented JSON output.
	FormatJSON Format = "json"
	// FormatCSV writes comma-separated tabular output.
	FormatCSV Format = "csv"
	// FormatTSV writes tab-separated tabular output.
	FormatTSV Format = "tsv"
)

var (
	errNilOutput        = errors.New("presenter output writer is nil")
	errNilValue         = errors.New("presenter value is nil")
	errInvalidFormat    = errors.New("unsupported output format")
	errConflictingFlags = errors.New("--json conflicts with --output")
	errNotTabular       = errors.New("output format requires tabular result")
)

// Renderable formats a structured result as plain text.
type Renderable interface {
	WriteText(output io.Writer) error
}

// Tabular exposes column headers and rows for CSV and
// TSV output formats.
type Tabular interface {
	TableHeaders() []string
	TableRows() [][]string
}

// Presenter writes a structured result to Out in Format.
type Presenter struct {
	Out    io.Writer
	Format Format
}

// ParseFormat validates a raw --output flag value.
//
// Callstack: cli > flags > [parse format]
//
// Called by:
//
//	ResolveFlagValues (output.go)
//
// What it does:
//  1. Accepts text, json, csv, or tsv.
//  2. Rejects any other value with a clear error.
//
// Example:
//
//	Input "tsv" returns FormatTSV and nil error.
//	Input "xml" returns an unsupported format error.
func ParseFormat(raw string) (Format, error) {
	switch Format(raw) {
	case FormatText, FormatJSON, FormatCSV, FormatTSV:
		return Format(raw), nil
	default:
		err := fmt.Errorf("%w %q; choose text, json, csv, or tsv", errInvalidFormat, raw)
		slog.Warn("output: invalid output format", "format", raw, "err", err)

		return "", err
	}
}

// ResolveFlagValues validates parsed --output and --json
// flag values and rejects conflicting combinations.
//
// Callstack: cli > flags > [resolve format]
//
// Called by:
//
//	resolveOutputFormat (output_flags.go)
//
// Calls:
//   - ParseFormat (output.go)
//
// What it does:
//  1. Parses outputRaw when hasOutputFlag is true,
//     defaulting to FormatText otherwise.
//  2. Rejects --json paired with an explicit non-json
//     --output value.
//  3. Selects FormatJSON when jsonMode is true.
//
// Example:
//
//	Passing --json with --output csv returns a
//	conflict error before the subcommand runs.
func ResolveFlagValues(
	outputRaw string,
	hasOutputFlag bool,
	outputChanged bool,
	jsonMode bool,
) (Format, error) {
	format := FormatText
	if hasOutputFlag {
		parsed, err := ParseFormat(outputRaw)
		if err != nil {
			return "", err
		}

		format = parsed
	}

	if jsonMode {
		if outputChanged && format != FormatJSON {
			err := fmt.Errorf("%w=%s", errConflictingFlags, format)
			slog.Warn("output: conflicting output flags", "format", format, "err", err)

			return "", err
		}

		format = FormatJSON
	}

	return format, nil
}

// ValidateLogFormat rejects tabular formats for
// long-lived log streams such as mwan-daemon run.
//
// Callstack: cli > run > [validate log format]
//
// Called by:
//
//	newRunCommand (run_command.go)
//
// What it does:
//  1. Permits empty, text, and json formats.
//  2. Rejects csv, tsv, and unknown formats.
//
// Example:
//
//	Passing FormatCSV to mwan-daemon run returns a
//	tabular requirement error.
func ValidateLogFormat(format Format) error {
	switch format {
	case "", FormatText, FormatJSON:
		return nil
	case FormatCSV, FormatTSV:
		err := fmt.Errorf("%w: %s", errNotTabular, format)
		slog.Warn(
			"output: non-tabular log stream rejected tabular format",
			"format",
			format,
			"err",
			err,
		)

		return err
	default:
		err := fmt.Errorf("%w %q; choose text, json, csv, or tsv", errInvalidFormat, format)
		slog.Warn("output: invalid log output format", "format", format, "err", err)

		return err
	}
}

// Present encodes value in presenter.Format and writes
// it to presenter.Out.
//
// Callstack: cli > command > [present] > writer
//
// Called by:
//
//	link-setup, checks, and version subcommands
//
// Calls:
//   - value.WriteText (in Renderable)
//   - writeDelimited (output.go)
//
// What it does:
//  1. Rejects nil writer or nil value.
//  2. Defaults an empty Format to FormatText.
//  3. Encodes value as text, indented JSON, CSV, or
//     TSV.
//
// Example:
//
//	Presenting a version report with FormatJSON writes
//	an indented JSON object to stdout.
func (presenter Presenter) Present(value Renderable) error {
	if presenter.Out == nil {
		return errNilOutput
	}

	if value == nil {
		return errNilValue
	}

	format := presenter.Format
	if format == "" {
		format = FormatText
	}

	switch format {
	case FormatText:
		if err := value.WriteText(presenter.Out); err != nil {
			wrapped := fmt.Errorf("write text output: %w", err)
			slog.Warn("output: write text failed", "err", wrapped)

			return wrapped
		}

		return nil
	case FormatJSON:
		encoder := json.NewEncoder(presenter.Out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(value); err != nil {
			wrapped := fmt.Errorf("encode json output: %w", err)
			slog.Warn("output: encode json failed", "err", wrapped)

			return wrapped
		}

		return nil
	case FormatCSV:
		return writeDelimited(presenter.Out, value, ',', format)
	case FormatTSV:
		return writeDelimited(presenter.Out, value, '\t', format)
	default:
		err := fmt.Errorf("%w %q; choose text, json, csv, or tsv", errInvalidFormat, format)
		slog.Warn("output: unsupported presenter format", "format", format, "err", err)

		return err
	}
}

func writeDelimited(writerOut io.Writer, value Renderable, comma rune, format Format) error {
	tabular, ok := value.(Tabular)
	if !ok {
		err := fmt.Errorf("%w: %s", errNotTabular, format)
		slog.Warn(
			"output: non-tabular result rejected tabular format",
			"format",
			format,
			"err",
			err,
		)

		return err
	}

	writer := csv.NewWriter(writerOut)
	writer.Comma = comma

	headers := tabular.TableHeaders()
	if len(headers) > 0 {
		if err := writer.Write(headers); err != nil {
			wrapped := fmt.Errorf("write %s header: %w", format, err)
			slog.Warn("output: write tabular header failed", "format", format, "err", wrapped)

			return wrapped
		}
	}

	for _, row := range tabular.TableRows() {
		if err := writer.Write(row); err != nil {
			wrapped := fmt.Errorf("write %s row: %w", format, err)
			slog.Warn("output: write tabular row failed", "format", format, "err", wrapped)

			return wrapped
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		wrapped := fmt.Errorf("flush %s output: %w", format, err)
		slog.Warn("output: flush tabular output failed", "format", format, "err", wrapped)

		return wrapped
	}

	return nil
}
