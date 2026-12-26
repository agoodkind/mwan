package checks_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/present"
)

func TestOwnedAddressesReportFormats(t *testing.T) {
	t.Parallel()

	report := checks.OwnedAddressesReport{
		OK:      false,
		Present: 1,
		Missing: 1,
		Addresses: []checks.OwnedAddressStatus{
			{Address: "203.0.113.3", Interface: "wan0", State: "present"},
			{Address: "203.0.113.4", Interface: "wan0", State: "missing"},
		},
	}

	t.Run(
		"text",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatText}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(text): %v", err)
			}

			for _, want := range []string{
				"owned address 203.0.113.3 on wan0: present\n",
				"owned address 203.0.113.4 on wan0: missing\n",
				"owned addresses: 1 present, 1 missing\n",
			} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("text output omits %q: %s", want, out.String())
				}
			}
		},
	)

	t.Run(
		"json",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatJSON}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(json): %v", err)
			}

			var decoded checks.OwnedAddressesReport
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			if decoded.OK || decoded.Present != 1 || decoded.Missing != 1 ||
				len(decoded.Addresses) != 2 {
				t.Fatalf("decoded = %+v", decoded)
			}
		},
	)

	t.Run(
		"csv and tsv",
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

				if len(rows) != 3 || rows[0][0] != "address" || rows[1][2] != "present" ||
					rows[2][2] != "missing" {
					t.Fatalf("%s rows = %v", tc.format, rows)
				}
			}
		},
	)
}

func TestReleaseCheckReportFormats(t *testing.T) {
	t.Parallel()

	receipts := netif.OwnedReleaseReceipts{
		LinksPresent:        true,
		AddressesPresent:    true,
		KernelPolicyPresent: true,
	}
	report := checks.ReleaseCheckReport{
		OK:            true,
		ConnectionID:  "provider-1",
		PreviousOwner: "mwan",
		Receipts:      &receipts,
	}

	t.Run(
		"json emits single valid document",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatJSON}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(json): %v", err)
			}

			var decoded checks.ReleaseCheckReport
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("expected single valid JSON document: %v\nraw: %s", err, out.String())
			}

			if !decoded.OK || decoded.ConnectionID != "provider-1" ||
				decoded.PreviousOwner != "mwan" ||
				decoded.Receipts == nil || !decoded.Receipts.LinksPresent {
				t.Fatalf("decoded = %+v", decoded)
			}
		},
	)

	t.Run(
		"text preserves receipt line and summary",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatText}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(text): %v", err)
			}

			if !strings.Contains(out.String(), `"links_present":true`) ||
				!strings.Contains(
					out.String(),
					"connection provider-1 ordinary ownership receipts are released",
				) {
				t.Fatalf("text output = %q", out.String())
			}
		},
	)

	t.Run(
		"csv",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatCSV}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(csv): %v", err)
			}

			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil {
				t.Fatalf("read csv: %v", err)
			}

			if len(rows) != 2 || rows[0][1] != "connection_id" || rows[1][1] != "provider-1" {
				t.Fatalf("csv rows = %v", rows)
			}
		},
	)
}

func TestFirewallInspectReportFormats(t *testing.T) {
	t.Parallel()

	report := checks.FirewallInspectReport{
		OK:    true,
		Lines: []string{"table inet mwan_filter {", "  chain input {", "}"},
	}

	t.Run(
		"text writes readback lines",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatText}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(text): %v", err)
			}

			want := "table inet mwan_filter {\n  chain input {\n}\n"
			if out.String() != want {
				t.Fatalf("text output = %q, want %q", out.String(), want)
			}
		},
	)

	t.Run(
		"json writes structured report",
		func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := (present.Presenter{Out: &out, Format: present.FormatJSON}).Present(
				report,
			); err != nil {
				t.Fatalf("Present(json): %v", err)
			}

			var decoded checks.FirewallInspectReport
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			if !decoded.OK || len(decoded.Lines) != 3 {
				t.Fatalf("decoded = %+v", decoded)
			}
		},
	)

	t.Run(
		"csv and tsv rejected for non-tabular firewall report",
		func(t *testing.T) {
			t.Parallel()

			for _, format := range []present.Format{present.FormatCSV, present.FormatTSV} {
				var out bytes.Buffer
				if err := (present.Presenter{Out: &out, Format: format}).Present(
					report,
				); err == nil {
					t.Fatalf("Present(%s) succeeded for non-tabular FirewallInspectReport", format)
				}
			}
		},
	)
}
