package provider_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/provider/internal/provider"
)

type fakeReleaseClient struct {
	lastURL string
	body    []byte
	err     error
}

func (f *fakeReleaseClient) Fetch(_ context.Context, rawURL string) ([]byte, error) {
	f.lastURL = rawURL
	if f.err != nil {
		return nil, f.err
	}

	return f.body, nil
}

type fakeDocumentValidator struct {
	lastStandard []byte
	config       *networkjson.Config
	err          error
}

func (f *fakeDocumentValidator) ValidateAndDecode(standard []byte) (*networkjson.Config, error) {
	f.lastStandard = append([]byte(nil), standard...)
	if f.err != nil {
		return nil, f.err
	}

	return f.config, nil
}

func TestInMemoryReleaseDataSourceWithFakeClient(t *testing.T) {
	t.Parallel()

	fakeClient := &fakeReleaseClient{
		body: []byte(fullChecksums()),
	}
	srv := newServerWithDeps(
		t,
		buildCommit,
		"https://releases.example.invalid/mwan",
		provider.Dependencies{
			ReleaseClient: fakeClient,
			Validator:     nil,
		},
	)

	data, diagnostics := srv.readRelease(t, releaseTag)
	if len(diagnostics) > 0 {
		t.Fatalf("unexpected diagnostics: %s", diagnosticText(diagnostics))
	}

	wantURL := "https://releases.example.invalid/mwan/" + releaseTag + "/checksums.txt"
	if fakeClient.lastURL != wantURL {
		t.Fatalf("fetched URL = %q, want %q", fakeClient.lastURL, wantURL)
	}

	if data.Architectures["amd64"].MwanSHA256 != amd64MwanHash {
		t.Fatalf("amd64 hash = %q, want %q", data.Architectures["amd64"].MwanSHA256, amd64MwanHash)
	}
}

func TestInMemoryReleaseDataSourceRejectsMissingClient(t *testing.T) {
	t.Parallel()

	srv := newServerWithDeps(
		t,
		buildCommit,
		"https://releases.example.invalid/mwan",
		provider.Dependencies{
			ReleaseClient: nil,
			Validator:     nil,
		},
	)

	_, diagnostics := srv.readRelease(t, releaseTag)
	if len(diagnostics) == 0 {
		t.Fatal("expected diagnostic when ReleaseClient is nil")
	}

	if !strings.Contains(diagnosticText(diagnostics), "Release client unavailable") {
		t.Fatalf("unexpected diagnostic: %s", diagnosticText(diagnostics))
	}
}

func TestInMemoryNetworkDataSourceWithFakeValidator(t *testing.T) {
	t.Parallel()

	fakeValidator := &fakeDocumentValidator{
		config: &networkjson.Config{},
	}
	srv := newServerWithDeps(
		t,
		buildCommit,
		"",
		provider.Dependencies{
			ReleaseClient: nil,
			Validator:     fakeValidator,
		},
	)

	state, diagnostics := srv.read(
		t,
		networkDataSource,
		map[string]tftypes.Value{
			"content": tftypes.NewValue(
				tftypes.String,
				`/* comment */ { "ietf-interfaces:interfaces": { "interface": [] } }`,
			),
		},
	)
	if len(diagnostics) > 0 {
		t.Fatalf("unexpected diagnostics: %s", diagnosticText(diagnostics))
	}

	if got := text(
		t,
		state,
		"canonical_content",
	); got != `{"ietf-interfaces:interfaces":{"interface":[]}}` {
		t.Fatalf("canonical_content = %q", got)
	}

	if len(fakeValidator.lastStandard) == 0 {
		t.Fatal("expected ValidateAndDecode to be called")
	}
}

func TestInMemoryNetworkDataSourceClassifiesValidatorErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		err         error
		wantSummary string
	}{
		{
			name: "schema error",
			err: &provider.DocumentValidationError{
				Kind: provider.DocumentErrorInvalidSchema,
				Err:  errors.New("unknown leaf"),
			},
			wantSummary: "Invalid network schema",
		},
		{
			name: "schema unavailable",
			err: &provider.DocumentValidationError{
				Kind: provider.DocumentErrorSchemaUnavailable,
				Err:  errors.New("libyang init failed"),
			},
			wantSummary: "Network schema unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				srv := newServerWithDeps(
					t,
					buildCommit,
					"",
					provider.Dependencies{
						ReleaseClient: nil,
						Validator:     &fakeDocumentValidator{err: tc.err},
					},
				)

				_, diagnostics := srv.read(
					t,
					networkDataSource,
					map[string]tftypes.Value{
						"content": tftypes.NewValue(tftypes.String, `{}`),
					},
				)
				if len(diagnostics) == 0 {
					t.Fatal("expected diagnostic error, got none")
				}

				if diagnostics[0].Summary != tc.wantSummary {
					t.Fatalf("summary = %q, want %q", diagnostics[0].Summary, tc.wantSummary)
				}
			},
		)
	}
}
