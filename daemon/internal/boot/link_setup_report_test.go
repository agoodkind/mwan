package boot_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/present"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

func writeBootSchemaDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if _, err := yangpub.WriteSchema(dir); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	return dir
}

func TestLinkSetupReportPresentation(t *testing.T) {
	t.Parallel()

	body, err := os.ReadFile("../../yang/instances/network-min.json")
	if err != nil {
		t.Fatal(err)
	}

	driverMatch := `"match": { "driver": "igc" }`
	macMatch := `"match": { "hardware-address": "02:00:5e:52:10:01" }`
	document := strings.Replace(string(body), driverMatch, macMatch, 1)
	internal := `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`
	owned := `{"name":"ownedboot0","type":"iana-if-type:other","goodkind-mwan-steering:connection-id":"ownedboot0","goodkind-mwan-steering:owner":"mwan","goodkind-mwan-steering:link":{"match":{"hardware-address":"02:00:5e:52:20:01"}}},`
	document = strings.Replace(document, internal, owned+internal, 1)

	networkPath := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(networkPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}

	unitDir := t.TempDir()
	report, err := boot.RunDir(
		t.Context(),
		boot.Options{
			NetworkPath: networkPath,
			SchemaDir:   writeBootSchemaDir(t),
		},
		unitDir,
	)
	if err != nil {
		t.Fatalf("RunDir: %v", err)
	}

	t.Run(
		"text mode emits empty output",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatText}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(text): %v", err)
			}

			if out.Len() != 0 {
				t.Fatalf("text output = %q, want empty", out.String())
			}
		},
	)

	t.Run(
		"json mode emits structured LinkSetupReport",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatJSON}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(json): %v", err)
			}

			var decoded boot.LinkSetupReport
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("unmarshal json: %v\nraw: %s", err, out.String())
			}

			if !decoded.OK || decoded.UnitDir != unitDir || len(decoded.FilesWritten) != 1 ||
				len(decoded.Links) != 1 || decoded.Links[0] != "ownedboot0" {
				t.Fatalf("decoded = %+v", decoded)
			}
		},
	)

	t.Run(
		"csv and tsv modes emit tabular rows",
		func(t *testing.T) {
			t.Parallel()

			for _, tc := range []struct {
				format present.Format
				comma  rune
			}{
				{format: present.FormatCSV, comma: ','},
				{format: present.FormatTSV, comma: '\t'},
			} {
				var out bytes.Buffer
				if err := (present.Presenter{Out: &out, Format: tc.format}).Present(
					report,
				); err != nil {
					t.Fatalf("Present(%s): %v", tc.format, err)
				}

				reader := csv.NewReader(&out)
				reader.Comma = tc.comma
				rows, err := reader.ReadAll()
				if err != nil {
					t.Fatalf("read %s: %v", tc.format, err)
				}

				if len(rows) != 2 || rows[0][0] != "ok" || rows[1][0] != "true" ||
					rows[1][3] != "ownedboot0" {
					t.Fatalf("%s rows = %v", tc.format, rows)
				}
			}
		},
	)
}

func TestLinkSetupReportOnError(t *testing.T) {
	t.Parallel()

	report, err := boot.RunDir(
		t.Context(),
		boot.Options{
			NetworkPath: filepath.Join(t.TempDir(), "missing.json"),
			SchemaDir:   writeBootSchemaDir(t),
		},
		t.TempDir(),
	)
	if err == nil {
		t.Fatal("RunDir with missing file returned nil, want error")
	}

	var out bytes.Buffer
	if presentErr := (present.Presenter{Out: &out, Format: present.FormatJSON}).Present(
		report,
	); presentErr != nil {
		t.Fatalf("Present(json): %v", presentErr)
	}

	var decoded boot.LinkSetupReport
	if unmarshalErr := json.Unmarshal(out.Bytes(), &decoded); unmarshalErr != nil {
		t.Fatalf("unmarshal json: %v\nraw: %s", unmarshalErr, out.String())
	}

	if decoded.OK || decoded.Error == "" {
		t.Fatalf("decoded error report = %+v, want OK=false and non-empty error", decoded)
	}
}
