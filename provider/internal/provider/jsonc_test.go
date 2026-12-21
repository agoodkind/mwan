package provider_test

// Provider JSONC tests verify that the mwan_network data source accepts
// single-line and block comments, returns canonical JSON and planned maps
// matching an uncommented document, preserves URL strings, and rejects
// unclosed comments and trailing commas.
//
// Example:
//
//	commented network-routes.json -> mwan_network -> identical canonical_content

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

func TestNetworkDataSourceAcceptsJSONCComments(t *testing.T) {
	t.Parallel()
	server := newNetworkServer(t)
	plain := readNetworkDocument(t, networkManagementEntry, networkManagementGateways)
	commented := "// OpenTofu mwan_network JSONC input\n" +
		"/* Multi-line block comment\n" +
		"   explaining gateway links */\n" +
		strings.Replace(
			plain,
			networkManagementGateways,
			networkManagementGateways+" // management gateways",
			1,
		) +
		"\n// trailing EOF comment without newline"

	wantState := server.mustReadNetwork(t, plain)
	gotState := server.mustReadNetwork(t, commented)

	for _, name := range append([]string{"canonical_content"}, networkMapNames()...) {
		if got, want := attribute(t, gotState, name), attribute(t, wantState, name); !got.Equal(
			want,
		) {
			t.Errorf("%s differs with JSONC comments:\ngot  %s\nwant %s", name, got, want)
		}
	}
}

func TestNetworkDataSourceRejectsInvalidJSONC(t *testing.T) {
	t.Parallel()
	server := newNetworkServer(t)
	plain := readNetworkDocument(t)

	for _, testCase := range []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "unclosed block comment",
			content: "/* unclosed comment\n" + plain,
			want:    "unclosed block comment",
		},
		{
			name: "trailing comma with comment",
			content: strings.Replace(
				plain,
				networkManagementEntry,
				`{ "name": "enmgmt0", "type": "iana-if-type:other", /* trailing */ }`,
				1,
			),
			want: "invalid character ','",
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				_, diagnostics := server.readNetwork(t, testCase.content)
				var joined strings.Builder

				for _, diag := range diagnostics {
					if diag.Severity == tfprotov6.DiagnosticSeverityError {
						joined.WriteString(diag.Summary)
						joined.WriteString(": ")
						joined.WriteString(diag.Detail)
						joined.WriteByte('\n')
					}
				}

				if !strings.Contains(joined.String(), "Invalid network document") ||
					!strings.Contains(joined.String(), testCase.want) {
					t.Fatalf(
						"diagnostics = %q, want Invalid network document and %q",
						joined.String(),
						testCase.want,
					)
				}
			},
		)
	}
}
