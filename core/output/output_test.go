package output_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"goodkind.io/mwan/core/output"
)

type sampleTabularReport struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func (report sampleTabularReport) WriteText(w io.Writer) error {
	_, err := fmt.Fprintf(w, "%s=%d\n", report.Name, report.Count)

	return err
}

func (sampleTabularReport) TableHeaders() []string {
	return []string{"name", "count"}
}

func (report sampleTabularReport) TableRows() [][]string {
	return [][]string{{report.Name, fmt.Sprintf("%d", report.Count)}}
}

type sampleTextOnlyReport struct {
	Line string `json:"line"`
}

func (report sampleTextOnlyReport) WriteText(w io.Writer) error {
	_, err := fmt.Fprintln(w, report.Line)

	return err
}

func TestPresenterFormatsTabularValue(t *testing.T) {
	t.Parallel()

	report := sampleTabularReport{Name: "wan0", Count: 3}

	t.Run(
		"default empty format writes text",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			presenter := output.Presenter{Out: &out, Format: ""}
			if err := presenter.Present(report); err != nil {
				t.Fatalf("Present(default): %v", err)
			}

			if out.String() != "wan0=3\n" {
				t.Fatalf("output = %q, want %q", out.String(), "wan0=3\n")
			}
		},
	)

	t.Run(
		"text format writes text",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			presenter := output.Presenter{Out: &out, Format: output.FormatText}
			if err := presenter.Present(report); err != nil {
				t.Fatalf("Present(text): %v", err)
			}

			if out.String() != "wan0=3\n" {
				t.Fatalf("output = %q, want %q", out.String(), "wan0=3\n")
			}
		},
	)

	t.Run(
		"json format writes indented json",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			presenter := output.Presenter{Out: &out, Format: output.FormatJSON}
			if err := presenter.Present(report); err != nil {
				t.Fatalf("Present(json): %v", err)
			}

			if !strings.Contains(out.String(), "\n  \"name\": \"wan0\"") {
				t.Fatalf("json output is not indented: %s", out.String())
			}

			var decoded sampleTabularReport
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("unmarshal json output: %v\nraw: %s", err, out.String())
			}

			if decoded != report {
				t.Fatalf("decoded = %+v, want %+v", decoded, report)
			}
		},
	)

	t.Run(
		"csv format writes comma-separated table",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			presenter := output.Presenter{Out: &out, Format: output.FormatCSV}
			if err := presenter.Present(report); err != nil {
				t.Fatalf("Present(csv): %v", err)
			}

			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil {
				t.Fatalf("read csv: %v", err)
			}

			if len(rows) != 2 || strings.Join(rows[0], ",") != "name,count" ||
				strings.Join(rows[1], ",") != "wan0,3" {
				t.Fatalf("csv rows = %v, want [[name count] [wan0 3]]", rows)
			}
		},
	)

	t.Run(
		"tsv format writes tab-separated table",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			presenter := output.Presenter{Out: &out, Format: output.FormatTSV}
			if err := presenter.Present(report); err != nil {
				t.Fatalf("Present(tsv): %v", err)
			}

			reader := csv.NewReader(&out)
			reader.Comma = '\t'
			rows, err := reader.ReadAll()
			if err != nil {
				t.Fatalf("read tsv: %v", err)
			}

			if len(rows) != 2 || strings.Join(rows[0], "\t") != "name\tcount" ||
				strings.Join(rows[1], "\t") != "wan0\t3" {
				t.Fatalf("tsv rows = %v, want [[name count] [wan0 3]]", rows)
			}
		},
	)
}

func TestPresenterRejectsInvalidInputsAndNonTabular(t *testing.T) {
	t.Parallel()

	textOnly := sampleTextOnlyReport{Line: "hello"}

	for _, format := range []output.Format{output.FormatCSV, output.FormatTSV} {
		t.Run(
			"non-tabular "+string(format),
			func(t *testing.T) {
				t.Parallel()

				var out bytes.Buffer
				err := (output.Presenter{Out: &out, Format: format}).Present(textOnly)
				if err == nil {
					t.Fatalf("Present(%s) succeeded for non-tabular value, want error", format)
				}

				if !strings.Contains(err.Error(), "tabular") {
					t.Fatalf("error = %q, want tabular message", err.Error())
				}
			},
		)
	}

	t.Run(
		"nil writer",
		func(t *testing.T) {
			t.Parallel()

			err := (output.Presenter{Out: nil, Format: output.FormatText}).Present(textOnly)
			if err == nil {
				t.Fatal("Present with nil writer succeeded, want error")
			}
		},
	)

	t.Run(
		"nil value",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			err := (output.Presenter{Out: &out, Format: output.FormatText}).Present(nil)
			if err == nil {
				t.Fatal("Present with nil value succeeded, want error")
			}
		},
	)

	t.Run(
		"unsupported format",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			err := (output.Presenter{Out: &out, Format: output.Format("xml")}).Present(textOnly)
			if err == nil {
				t.Fatal("Present with unsupported format succeeded, want error")
			}
		},
	)
}

func TestResolveFlagValuesAndValidateLogFormat(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		outputRaw     string
		hasOutputFlag bool
		outputChanged bool
		jsonMode      bool
		want          output.Format
		wantErr       string
	}{
		{name: "no flags defaults text", want: output.FormatText},
		{
			name:          "explicit text",
			outputRaw:     "text",
			hasOutputFlag: true,
			outputChanged: true,
			want:          output.FormatText,
		},
		{
			name:          "explicit json",
			outputRaw:     "json",
			hasOutputFlag: true,
			outputChanged: true,
			want:          output.FormatJSON,
		},
		{
			name:          "explicit csv",
			outputRaw:     "csv",
			hasOutputFlag: true,
			outputChanged: true,
			want:          output.FormatCSV,
		},
		{
			name:          "explicit tsv",
			outputRaw:     "tsv",
			hasOutputFlag: true,
			outputChanged: true,
			want:          output.FormatTSV,
		},
		{
			name:          "json shorthand",
			outputRaw:     "text",
			hasOutputFlag: true,
			jsonMode:      true,
			want:          output.FormatJSON,
		},
		{
			name:          "json with output json",
			outputRaw:     "json",
			hasOutputFlag: true,
			outputChanged: true,
			jsonMode:      true,
			want:          output.FormatJSON,
		},
		{
			name:          "json conflicts with output text",
			outputRaw:     "text",
			hasOutputFlag: true,
			outputChanged: true,
			jsonMode:      true,
			wantErr:       "conflicts",
		},
		{
			name:          "json conflicts with output csv",
			outputRaw:     "csv",
			hasOutputFlag: true,
			outputChanged: true,
			jsonMode:      true,
			wantErr:       "conflicts",
		},
		{
			name:          "unsupported output format",
			outputRaw:     "yaml",
			hasOutputFlag: true,
			outputChanged: true,
			wantErr:       "unsupported",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got, err := output.ResolveFlagValues(
					tc.outputRaw,
					tc.hasOutputFlag,
					tc.outputChanged,
					tc.jsonMode,
				)
				if tc.wantErr != "" {
					if err == nil {
						t.Fatalf("ResolveFlagValues = %q, nil; want error %q", got, tc.wantErr)
					}

					if !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
					}

					return
				}

				if err != nil {
					t.Fatalf("ResolveFlagValues: %v", err)
				}

				if got != tc.want {
					t.Fatalf("ResolveFlagValues = %q, want %q", got, tc.want)
				}
			},
		)
	}

	t.Run(
		"ValidateLogFormat",
		func(t *testing.T) {
			t.Parallel()

			for _, okFormat := range []output.Format{"", output.FormatText, output.FormatJSON} {
				if err := output.ValidateLogFormat(okFormat); err != nil {
					t.Fatalf("ValidateLogFormat(%q): %v", okFormat, err)
				}
			}

			for _, badFormat := range []output.Format{
				output.FormatCSV,
				output.FormatTSV,
				output.Format("xml"),
			} {
				if err := output.ValidateLogFormat(badFormat); err == nil {
					t.Fatalf("ValidateLogFormat(%q) = nil, want error", badFormat)
				}
			}
		},
	)
}
