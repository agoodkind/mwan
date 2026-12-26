// Package present renders structured mwan-daemon subcommand results as plain
// text, indented JSON, CSV, or TSV through a single presentation chokepoint.
//
// Example:
//
//	Format: json
//	Output: {"version": "1.0.0", "build": "commit=abc", "libsysrepo": "7.0.0"}
package present

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"
)

const (
	// OutputFlagName is the persistent root flag name that chooses the output
	// encoding (text, json, csv, or tsv).
	OutputFlagName = "output"
	// JSONFlagName is the persistent root shorthand flag name for --output json.
	JSONFlagName = "json"
)

// Format identifies the output encoding for structured mwan-daemon results.
type Format string

const (
	// FormatText writes human-readable plain text output.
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

// Renderable formats a structured command result as plain text.
type Renderable interface {
	WriteText(output io.Writer) error
}

// Tabular exposes column headers and rows for CSV and TSV output formats.
type Tabular interface {
	TableHeaders() []string
	TableRows() [][]string
}

// Presenter writes a structured command result to Out in the chosen Format.
type Presenter struct {
	Out    io.Writer
	Format Format
}

// ParseFormat validates a raw --output flag value.
//
// Example:
//
//	Input:  "tsv" -> FormatTSV, nil
//	Input:  "xml" -> "", error "unsupported output format \"xml\""
func ParseFormat(raw string) (Format, error) {
	switch Format(raw) {
	case FormatText, FormatJSON, FormatCSV, FormatTSV:
		return Format(raw), nil
	default:
		err := fmt.Errorf("%w %q; choose text, json, csv, or tsv", errInvalidFormat, raw)
		slog.Warn("present: invalid output format", "format", raw, "err", err)

		return "", err
	}
}

// ResolveFormat reads the inherited --output and --json flags from command and
// rejects invalid or conflicting combinations.
//
// Standalone subcommands invoked without the root command default to
// FormatText when neither flag is registered.
//
// Example:
//
//	Flags:  --json --output csv -> error "--json conflicts with --output=csv"
//	Flags:  --json              -> FormatJSON, nil
func ResolveFormat(command *cobra.Command) (Format, error) {
	if command == nil {
		return FormatText, nil
	}

	format := FormatText
	outputChanged := false

	if outputFlag := command.Flags().Lookup(OutputFlagName); outputFlag != nil {
		parsed, err := ParseFormat(outputFlag.Value.String())
		if err != nil {
			return "", err
		}

		format = parsed
		outputChanged = outputFlag.Changed
	}

	jsonMode := false
	if jsonFlag := command.Flags().Lookup(JSONFlagName); jsonFlag != nil {
		enabled, err := command.Flags().GetBool(JSONFlagName)
		if err != nil {
			wrapped := fmt.Errorf("read --%s flag: %w", JSONFlagName, err)
			slog.Warn("present: read json flag failed", "err", wrapped)

			return "", wrapped
		}

		jsonMode = enabled
	}

	if jsonMode {
		if outputChanged && format != FormatJSON {
			err := fmt.Errorf("%w=%s", errConflictingFlags, format)
			slog.Warn("present: conflicting output flags", "format", format, "err", err)

			return "", err
		}

		format = FormatJSON
	}

	return format, nil
}

// ValidateLogFormat rejects tabular formats for long-lived log streams such as
// mwan-daemon run.
//
// Example:
//
//	Input:  FormatJSON -> nil
//	Input:  FormatCSV  -> error "output format requires tabular result: csv"
func ValidateLogFormat(format Format) error {
	switch format {
	case "", FormatText, FormatJSON:
		return nil
	case FormatCSV, FormatTSV:
		err := fmt.Errorf("%w: %s", errNotTabular, format)
		slog.Warn(
			"present: non-tabular log stream rejected tabular format",
			"format",
			format,
			"err",
			err,
		)

		return err
	default:
		err := fmt.Errorf("%w %q; choose text, json, csv, or tsv", errInvalidFormat, format)
		slog.Warn("present: invalid log output format", "format", format, "err", err)

		return err
	}
}

// FromCommand builds a Presenter from a Cobra command's output stream and
// inherited --output and --json flags.
//
// Example:
//
//	Command: mwan-daemon --output csv version
//	Result:  Presenter{Out: stdout, Format: FormatCSV}, nil
func FromCommand(command *cobra.Command) (Presenter, error) {
	format, err := ResolveFormat(command)
	if err != nil {
		return Presenter{Out: nil, Format: ""}, err
	}

	var out io.Writer
	if command != nil {
		out = command.OutOrStdout()
	}

	return Presenter{
		Out:    out,
		Format: format,
	}, nil
}

// Present encodes value in presenter.Format and writes it to presenter.Out.
//
// Example:
//
//	Format: FormatJSON -> indented JSON object written to Out
//	Format: FormatText -> plain text written via value.WriteText(Out)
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
			slog.Warn("present: write text failed", "err", wrapped)

			return wrapped
		}

		return nil
	case FormatJSON:
		encoder := json.NewEncoder(presenter.Out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(value); err != nil {
			wrapped := fmt.Errorf("encode json output: %w", err)
			slog.Warn("present: encode json failed", "err", wrapped)

			return wrapped
		}

		return nil
	case FormatCSV:
		return writeDelimited(presenter.Out, value, ',', format)
	case FormatTSV:
		return writeDelimited(presenter.Out, value, '\t', format)
	default:
		err := fmt.Errorf("%w %q; choose text, json, csv, or tsv", errInvalidFormat, format)
		slog.Warn("present: unsupported presenter format", "format", format, "err", err)

		return err
	}
}

func writeDelimited(output io.Writer, value Renderable, comma rune, format Format) error {
	tabular, ok := value.(Tabular)
	if !ok {
		err := fmt.Errorf("%w: %s", errNotTabular, format)
		slog.Warn(
			"present: non-tabular result rejected tabular format",
			"format",
			format,
			"err",
			err,
		)

		return err
	}

	writer := csv.NewWriter(output)
	writer.Comma = comma

	headers := tabular.TableHeaders()
	if len(headers) > 0 {
		if err := writer.Write(headers); err != nil {
			wrapped := fmt.Errorf("write %s header: %w", format, err)
			slog.Warn("present: write tabular header failed", "format", format, "err", wrapped)

			return wrapped
		}
	}

	for _, row := range tabular.TableRows() {
		if err := writer.Write(row); err != nil {
			wrapped := fmt.Errorf("write %s row: %w", format, err)
			slog.Warn("present: write tabular row failed", "format", format, "err", wrapped)

			return wrapped
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		wrapped := fmt.Errorf("flush %s output: %w", format, err)
		slog.Warn("present: flush tabular output failed", "format", format, "err", wrapped)

		return wrapped
	}

	return nil
}
