package runtime

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/core/output"
)

func TestResolveOutputFormatFromCobraFlags(t *testing.T) {
	t.Parallel()

	newCommand := func(args ...string) *cobra.Command {
		root := &cobra.Command{Use: "mwan-daemon"}
		root.PersistentFlags().String(output.OutputFlagName, string(output.FormatText), "")
		root.PersistentFlags().Bool(output.JSONFlagName, false, "")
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
		want    output.Format
		wantErr string
	}{
		{name: "default text", args: nil, want: output.FormatText},
		{name: "explicit json", args: []string{"--output", "json"}, want: output.FormatJSON},
		{name: "explicit csv", args: []string{"--output", "csv"}, want: output.FormatCSV},
		{name: "explicit tsv", args: []string{"--output", "tsv"}, want: output.FormatTSV},
		{name: "json shorthand", args: []string{"--json"}, want: output.FormatJSON},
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
				got, err := resolveOutputFormat(cmd)
				if testCase.wantErr != "" {
					if err == nil {
						t.Fatalf("resolveOutputFormat(%v) = %q, nil; want err", testCase.args, got)
					}

					if !strings.Contains(err.Error(), testCase.wantErr) {
						t.Fatalf("error = %q, want %q", err.Error(), testCase.wantErr)
					}

					return
				}

				if err != nil {
					t.Fatalf("resolveOutputFormat(%v): %v", testCase.args, err)
				}

				if got != testCase.want {
					t.Fatalf(
						"resolveOutputFormat(%v) = %q, want %q",
						testCase.args,
						got,
						testCase.want,
					)
				}
			},
		)
	}

	t.Run(
		"standalone command without root flags defaults to text",
		func(t *testing.T) {
			t.Parallel()

			standalone := &cobra.Command{Use: "standalone"}
			got, err := resolveOutputFormat(standalone)
			if err != nil {
				t.Fatalf("resolveOutputFormat(standalone): %v", err)
			}

			if got != output.FormatText {
				t.Fatalf("resolveOutputFormat(standalone) = %q, want %q", got, output.FormatText)
			}
		},
	)
}
