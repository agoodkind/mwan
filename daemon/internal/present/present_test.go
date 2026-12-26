package present_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/daemon/internal/present"
)

type sampleTabularReport struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func (report sampleTabularReport) WriteText(output io.Writer) error {
	_, err := fmt.Fprintf(output, "%s=%d\n", report.Name, report.Count)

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

func (report sampleTextOnlyReport) WriteText(output io.Writer) error {
	_, err := fmt.Fprintln(output, report.Line)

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
			presenter := present.Presenter{Out: &out, Format: ""}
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
			presenter := present.Presenter{Out: &out, Format: present.FormatText}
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
			presenter := present.Presenter{Out: &out, Format: present.FormatJSON}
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
			presenter := present.Presenter{Out: &out, Format: present.FormatCSV}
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
			presenter := present.Presenter{Out: &out, Format: present.FormatTSV}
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

	for _, format := range []present.Format{present.FormatCSV, present.FormatTSV} {
		t.Run(
			"non-tabular "+string(format),
			func(t *testing.T) {
				t.Parallel()

				var out bytes.Buffer
				err := (present.Presenter{Out: &out, Format: format}).Present(textOnly)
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

			err := (present.Presenter{Out: nil, Format: present.FormatText}).Present(textOnly)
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
			err := (present.Presenter{Out: &out, Format: present.FormatText}).Present(nil)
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
			err := (present.Presenter{Out: &out, Format: present.Format("xml")}).Present(textOnly)
			if err == nil {
				t.Fatal("Present with unsupported format succeeded, want error")
			}
		},
	)
}

func TestResolveFormatAndValidateLogFormat(t *testing.T) {
	t.Parallel()

	newCommand := func(args ...string) *cobra.Command {
		root := &cobra.Command{Use: "mwan-daemon"}
		root.PersistentFlags().String(present.OutputFlagName, string(present.FormatText), "")
		root.PersistentFlags().Bool(present.JSONFlagName, false, "")
		child := &cobra.Command{
			Use:  "sub",
			RunE: func(*cobra.Command, []string) error { return nil },
		}
		root.AddCommand(child)
		root.SetArgs(append([]string{"sub"}, args...))
		if err := root.Execute(); err != nil {
			t.Fatalf("Execute(%v): %v", args, err)
		}

		return child
	}

	cases := []struct {
		name    string
		args    []string
		want    present.Format
		wantErr string
	}{
		{name: "default text", args: nil, want: present.FormatText},
		{name: "explicit text", args: []string{"--output", "text"}, want: present.FormatText},
		{name: "explicit json", args: []string{"--output", "json"}, want: present.FormatJSON},
		{name: "explicit csv", args: []string{"--output", "csv"}, want: present.FormatCSV},
		{name: "explicit tsv", args: []string{"--output", "tsv"}, want: present.FormatTSV},
		{name: "json shorthand", args: []string{"--json"}, want: present.FormatJSON},
		{
			name: "json with output json",
			args: []string{"--json", "--output", "json"},
			want: present.FormatJSON,
		},
		{
			name:    "json conflicts with output text",
			args:    []string{"--json", "--output", "text"},
			wantErr: "conflicts",
		},
		{
			name:    "json conflicts with output csv",
			args:    []string{"--json", "--output", "csv"},
			wantErr: "conflicts",
		},
		{
			name:    "unsupported output format",
			args:    []string{"--output", "yaml"},
			wantErr: "unsupported",
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				cmd := newCommand(testCase.args...)
				got, err := present.ResolveFormat(cmd)
				if testCase.wantErr != "" {
					if err == nil {
						t.Fatalf(
							"ResolveFormat(%v) = %q, nil; want error containing %q",
							testCase.args,
							got,
							testCase.wantErr,
						)
					}

					if !strings.Contains(err.Error(), testCase.wantErr) {
						t.Fatalf("error = %q, want substring %q", err.Error(), testCase.wantErr)
					}

					return
				}

				if err != nil {
					t.Fatalf("ResolveFormat(%v): %v", testCase.args, err)
				}

				if got != testCase.want {
					t.Fatalf("ResolveFormat(%v) = %q, want %q", testCase.args, got, testCase.want)
				}
			},
		)
	}

	t.Run(
		"standalone command without root flags defaults to text",
		func(t *testing.T) {
			t.Parallel()

			standalone := &cobra.Command{Use: "standalone"}
			got, err := present.ResolveFormat(standalone)
			if err != nil {
				t.Fatalf("ResolveFormat(standalone): %v", err)
			}

			if got != present.FormatText {
				t.Fatalf("ResolveFormat(standalone) = %q, want %q", got, present.FormatText)
			}
		},
	)

	t.Run(
		"ValidateLogFormat",
		func(t *testing.T) {
			t.Parallel()

			for _, okFormat := range []present.Format{"", present.FormatText, present.FormatJSON} {
				if err := present.ValidateLogFormat(okFormat); err != nil {
					t.Fatalf("ValidateLogFormat(%q): %v", okFormat, err)
				}
			}

			for _, badFormat := range []present.Format{
				present.FormatCSV,
				present.FormatTSV,
				present.Format("xml"),
			} {
				if err := present.ValidateLogFormat(badFormat); err == nil {
					t.Fatalf("ValidateLogFormat(%q) = nil, want error", badFormat)
				}
			}
		},
	)
}
