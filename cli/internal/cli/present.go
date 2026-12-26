package cli

// Presenter is the single structured-to-presentation chokepoint for mwan-cli.
// Subcommands construct typed Result or StreamEvent values and pass them to
// Presenter so text, JSON, CSV, and TSV selection lives in one place.
//
// Example:
//
//	Input:  mwan-cli --output csv forwarding
//	Output:
//	  family,state
//	  ipv4,up
//	  ipv6,down

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"goodkind.io/mwan/cli/internal/version"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

// OutputFormat selects how Presenter encodes structured command results.
type OutputFormat string

// Supported output formats accepted by --output and --json.
const (
	FormatText OutputFormat = "text"
	FormatJSON OutputFormat = "json"
	FormatCSV  OutputFormat = "csv"
	FormatTSV  OutputFormat = "tsv"
)

// jsonPayload carries the concrete value a Result exposes to Presenter for
// JSON encoding.
type jsonPayload struct {
	proto   proto.Message
	version *version.Metadata
}

// Result represents a structured subcommand response that can render itself as
// human-readable text or expose its underlying payload for JSON encoding.
type Result interface {
	WriteText(writer io.Writer) error
	jsonPayload() jsonPayload
}

// Tabular is an optional interface implemented by Result values that support
// delimited CSV and TSV output.
type Tabular interface {
	TableHeaders() []string
	TableRows() [][]string
}

// StreamEvent represents one structured item from a streaming subcommand such
// as watch. It renders as a single text line or exposes its DaemonEvent for
// compact single-line JSON encoding.
type StreamEvent interface {
	WriteText(writer io.Writer) error
	daemonEvent() *mwanv1.DaemonEvent
}

// Presenter is the single structured-to-presentation chokepoint for mwan-cli.
// It renders Result and StreamEvent values according to Format into Out.
type Presenter struct {
	Format OutputFormat
	Out    io.Writer
}

// Present writes result to p.Out using p.Format.
//
// For FormatJSON, Present encodes protobuf payloads with indented protojson
// (EmitUnpopulated enabled) and build metadata with indented JSON. For
// FormatCSV and FormatTSV, Present writes delimited rows when result
// implements Tabular and returns ErrUnsupportedOutputFormat otherwise. For
// FormatText, Present calls result.WriteText and wraps any write error.
//
// Example:
//
//	Output:
//	  {
//	    "ipv4": "FORWARDING_STATE_UP",
//	    "ipv6": "FORWARDING_STATE_DOWN"
//	  }
func (p Presenter) Present(result Result) error {
	switch p.Format {
	case FormatJSON:
		payload := result.jsonPayload()
		if payload.proto != nil {
			return writeProtoJSON(p.Out, payload.proto)
		}

		return writeVersionJSON(p.Out, payload.version)
	case FormatCSV:
		return writeDelimited(p.Out, ',', FormatCSV, result)
	case FormatTSV:
		return writeDelimited(p.Out, '\t', FormatTSV, result)
	case FormatText:
		if err := result.WriteText(p.Out); err != nil {
			slog.Error("failed to render text result", "err", err)

			return fmt.Errorf("write text result: %w", err)
		}

		return nil
	default:
		err := fmt.Errorf("%w: %q", ErrInvalidOutputFormat, p.Format)
		slog.Error("unsupported presenter format", "format", p.Format, "err", err)

		return err
	}
}

// PresentEvent writes one streaming event to p.Out using p.Format.
//
// For FormatJSON, PresentEvent encodes the event protobuf message as one
// compact JSON line with unpopulated fields emitted. For FormatText,
// PresentEvent calls event.WriteText. For FormatCSV and FormatTSV,
// PresentEvent returns ErrUnsupportedOutputFormat because streaming events do
// not support tabular output.
//
// Example:
//
//	Output: {"timestampEpoch":"1700000300","configChanged":{"oldHash":"a","newHash":"b"}}
func (p Presenter) PresentEvent(event StreamEvent) error {
	switch p.Format {
	case FormatJSON:
		return writeProtoJSONLine(p.Out, event.daemonEvent())
	case FormatText:
		if err := event.WriteText(p.Out); err != nil {
			slog.Error("failed to render text event", "err", err)

			return fmt.Errorf("write text event: %w", err)
		}

		return nil
	case FormatCSV, FormatTSV:
		err := fmt.Errorf(
			"%w: %s is not supported for streaming watch events",
			ErrUnsupportedOutputFormat,
			p.Format,
		)
		slog.Error("unsupported streaming event format", "format", p.Format, "err", err)

		return err
	default:
		err := fmt.Errorf("%w: %q", ErrInvalidOutputFormat, p.Format)
		slog.Error("unsupported presenter event format", "format", p.Format, "err", err)

		return err
	}
}

// writeDelimited encodes a Tabular result as CSV or TSV using encoding/csv.
func writeDelimited(
	writer io.Writer,
	comma rune,
	format OutputFormat,
	result Result,
) error {
	tabular, ok := result.(Tabular)
	if !ok {
		err := fmt.Errorf(
			"%w: %s is not supported for this command",
			ErrUnsupportedOutputFormat,
			format,
		)
		slog.Error("command result does not support tabular format", "format", format, "err", err)

		return err
	}

	csvWriter := csv.NewWriter(writer)
	csvWriter.Comma = comma

	if err := csvWriter.Write(tabular.TableHeaders()); err != nil {
		slog.Error("failed to write delimited header", "format", format, "err", err)

		return fmt.Errorf("write %s header: %w", format, err)
	}

	for _, row := range tabular.TableRows() {
		if err := csvWriter.Write(row); err != nil {
			slog.Error("failed to write delimited row", "format", format, "err", err)

			return fmt.Errorf("write %s row: %w", format, err)
		}
	}

	csvWriter.Flush()

	if err := csvWriter.Error(); err != nil {
		slog.Error("failed to flush delimited output", "format", format, "err", err)

		return fmt.Errorf("flush %s output: %w", format, err)
	}

	return nil
}

// writeProtoJSON marshals msg as indented JSON with unpopulated fields
// included and writes a trailing newline to writer.
func writeProtoJSON(writer io.Writer, msg proto.Message) error {
	opts := protojson.MarshalOptions{
		Multiline:       true,
		Indent:          "  ",
		EmitUnpopulated: true,
	}

	raw, err := opts.Marshal(msg)
	if err != nil {
		slog.Error("failed to marshal protobuf message as JSON", "err", err)

		return fmt.Errorf("marshal protobuf JSON: %w", err)
	}

	return writeText(writer, string(raw)+"\n")
}

// writeProtoJSONLine marshals msg as a single compact JSON line for
// streaming commands such as watch so line-oriented consumers can parse
// each event incrementally.
func writeProtoJSONLine(writer io.Writer, msg proto.Message) error {
	opts := protojson.MarshalOptions{
		EmitUnpopulated: true,
	}

	raw, err := opts.Marshal(msg)
	if err != nil {
		slog.Error("failed to marshal streaming event as JSON", "err", err)

		return fmt.Errorf("marshal event JSON: %w", err)
	}

	return writeText(writer, string(raw)+"\n")
}

// writeVersionJSON marshals local build metadata as indented JSON with a
// trailing newline.
func writeVersionJSON(writer io.Writer, meta *version.Metadata) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		slog.Error("failed to marshal version metadata as JSON", "err", err)

		return fmt.Errorf("marshal version JSON: %w", err)
	}

	return writeText(writer, string(raw)+"\n")
}
