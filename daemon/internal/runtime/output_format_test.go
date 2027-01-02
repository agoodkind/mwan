package runtime_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	yangpub "goodkind.io/mwan/daemon/internal/backends/sysrepo"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/runtime"
)

const testMinNetworkDoc = "../../yang/instances/network-min.json"

func runCLI(args ...string) (int, string, string) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	code := runtime.Run(args, strings.NewReader(""), &stdout, &stderr, logger)

	return code, stdout.String(), stderr.String()
}

func writeRuntimeSchemaDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if _, err := yangpub.WriteSchema(dir); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	return dir
}

func TestVersionSubcommandOutputFormats(t *testing.T) {
	t.Parallel()

	t.Run(
		"default text",
		func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runCLI("version")
			if code != 0 {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}

			if !strings.HasPrefix(stdout, "version=") || !strings.Contains(stdout, "libsysrepo=") {
				t.Fatalf("stdout = %q", stdout)
			}
		},
	)

	for _, args := range [][]string{
		{"--json", "version"},
		{"version", "--json"},
		{"--output", "json", "version"},
		{"version", "--output", "json"},
	} {
		t.Run(
			strings.Join(args, " "),
			func(t *testing.T) {
				t.Parallel()

				code, stdout, stderr := runCLI(args...)
				if code != 0 {
					t.Fatalf("exit = %d, stderr = %q", code, stderr)
				}

				var report runtime.VersionReport
				if err := json.Unmarshal([]byte(stdout), &report); err != nil {
					t.Fatalf("unmarshal json: %v\nstdout: %s", err, stdout)
				}

				if report.Version == "" || report.Build == "" || report.Libsysrepo == "" {
					t.Fatalf("report = %+v", report)
				}
			},
		)
	}

	for _, tc := range []struct {
		format string
		comma  rune
	}{
		{format: "csv", comma: ','},
		{format: "tsv", comma: '\t'},
	} {
		t.Run(
			"output "+tc.format,
			func(t *testing.T) {
				t.Parallel()

				code, stdout, stderr := runCLI("--output", tc.format, "version")
				if code != 0 {
					t.Fatalf("exit = %d, stderr = %q", code, stderr)
				}

				reader := csv.NewReader(strings.NewReader(stdout))
				reader.Comma = tc.comma
				rows, err := reader.ReadAll()
				if err != nil {
					t.Fatalf("read %s: %v", tc.format, err)
				}

				if len(rows) != 2 || strings.Join(rows[0], ",") != "version,build,libsysrepo" ||
					rows[1][0] == "" {
					t.Fatalf("rows = %v", rows)
				}
			},
		)
	}
}

func TestCheckNetworkSubcommandOutputFormats(t *testing.T) {
	t.Parallel()

	schemaDir := writeRuntimeSchemaDir(t)

	t.Run(
		"valid document json",
		func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runCLI("--json", "check-network", testMinNetworkDoc, schemaDir)
			if code != 0 {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout, stderr)
			}

			var report checks.NetworkCheckReport
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatalf("unmarshal json: %v\nstdout: %s", err, stdout)
			}

			if !report.OK || report.Providers != 3 || report.Rejected != 0 || report.Error != "" {
				t.Fatalf("report = %+v", report)
			}
		},
	)

	t.Run(
		"missing file emits valid json and exits 1",
		func(t *testing.T) {
			t.Parallel()

			missing := filepath.Join(t.TempDir(), "absent.json")
			code, stdout, _ := runCLI("--json", "check-network", missing, schemaDir)
			if code != 1 {
				t.Fatalf("exit = %d, want 1", code)
			}

			var report checks.NetworkCheckReport
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatalf("unmarshal json on failure: %v\nstdout: %s", err, stdout)
			}

			if report.OK || report.Error == "" {
				t.Fatalf("report = %+v, want OK=false and non-empty Error", report)
			}
		},
	)

	t.Run(
		"csv output on valid document",
		func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runCLI(
				"--output",
				"csv",
				"check-network",
				testMinNetworkDoc,
				schemaDir,
			)
			if code != 0 {
				t.Fatalf("exit = %d, stderr = %q", code, stderr)
			}

			rows, err := csv.NewReader(strings.NewReader(stdout)).ReadAll()
			if err != nil {
				t.Fatalf("read csv: %v", err)
			}

			if len(rows) != 2 || rows[1][0] != "true" || rows[1][1] != "3" || rows[1][2] != "0" {
				t.Fatalf("csv rows = %v", rows)
			}
		},
	)
}

func TestSubcommandsEmitJSONOnFailureAndRejectConflicts(t *testing.T) {
	t.Parallel()

	schemaDir := writeRuntimeSchemaDir(t)
	missing := filepath.Join(t.TempDir(), "absent.json")

	t.Run(
		"check-release failure emits single json document",
		func(t *testing.T) {
			t.Parallel()

			code, stdout, _ := runCLI(
				"--json",
				"check-release",
				"provider-1",
				"mwan",
				"--config",
				filepath.Join(t.TempDir(), "missing.toml"),
			)
			if code != 1 {
				t.Fatalf("exit = %d, want 1", code)
			}

			var report checks.ReleaseCheckReport
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatalf("unmarshal check-release json: %v\nstdout: %s", err, stdout)
			}

			if report.OK || report.ConnectionID != "provider-1" || report.PreviousOwner != "mwan" ||
				report.Error == "" {
				t.Fatalf("report = %+v", report)
			}
		},
	)

	t.Run(
		"check-firewall and inspect-firewall emit json on failure",
		func(t *testing.T) {
			t.Parallel()

			for _, subcommand := range []string{"check-firewall", "inspect-firewall"} {
				code, stdout, _ := runCLI("--json", subcommand, missing, schemaDir)
				if code != 1 {
					t.Fatalf("%s exit = %d, want 1", subcommand, code)
				}

				var report checks.FirewallInspectReport
				if err := json.Unmarshal([]byte(stdout), &report); err != nil {
					t.Fatalf("%s unmarshal json: %v\nstdout: %s", subcommand, err, stdout)
				}

				if report.OK || report.Error == "" {
					t.Fatalf("%s report = %+v", subcommand, report)
				}
			}
		},
	)

	t.Run(
		"link-setup emits json on failure and empty stdout in text mode",
		func(t *testing.T) {
			t.Parallel()

			code, stdout, _ := runCLI(
				"--json",
				"link-setup",
				"--network",
				missing,
				"--schema-dir",
				schemaDir,
			)
			if code != 1 {
				t.Fatalf("link-setup --json exit = %d, want 1", code)
			}

			var report boot.LinkSetupReport
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatalf("unmarshal link-setup json: %v\nstdout: %s", err, stdout)
			}

			if report.OK || report.Error == "" {
				t.Fatalf("report = %+v", report)
			}

			textCode, textStdout, _ := runCLI(
				"link-setup",
				"--network",
				missing,
				"--schema-dir",
				schemaDir,
			)
			if textCode != 1 || textStdout != "" {
				t.Fatalf(
					"text link-setup code=%d stdout=%q, want code=1 stdout=\"\"",
					textCode,
					textStdout,
				)
			}
		},
	)

	t.Run(
		"conflicting --json and --output returns error",
		func(t *testing.T) {
			t.Parallel()

			code, _, stderr := runCLI("--json", "--output", "csv", "version")
			if code == 0 {
				t.Fatal("conflicting flags exited 0, want non-zero")
			}

			if !strings.Contains(stderr, "conflicts") {
				t.Fatalf("stderr = %q, want conflict message", stderr)
			}
		},
	)

	t.Run(
		"invalid --output returns error",
		func(t *testing.T) {
			t.Parallel()

			code, _, stderr := runCLI("--output", "xml", "version")
			if code == 0 {
				t.Fatal("invalid --output exited 0, want non-zero")
			}

			if !strings.Contains(stderr, "unsupported") {
				t.Fatalf("stderr = %q, want unsupported message", stderr)
			}
		},
	)

	t.Run(
		"run rejects tabular formats",
		func(t *testing.T) {
			t.Parallel()

			for _, format := range []string{"csv", "tsv"} {
				code, _, stderr := runCLI("--output", format, "run")
				if code == 0 {
					t.Fatalf("run --output %s exited 0, want non-zero", format)
				}

				if !strings.Contains(stderr, "tabular") {
					t.Fatalf("run --output %s stderr = %q, want tabular error", format, stderr)
				}
			}
		},
	)
}
