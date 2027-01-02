// Package provider exposes MWAN deployment data to OpenTofu.
// It does not install files or manage services.
package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"goodkind.io/mwan/provider/internal/release"
)

const providerTypeName = "mwan"

type mwanProvider struct {
	buildCommit string
	deps        Dependencies
}

type providerModel struct {
	ReleaseBaseURL types.String `tfsdk:"release_base_url"`
}

type providerData struct {
	buildCommit    string
	releaseBaseURL string
	releaseClient  ReleaseClient
	validator      DocumentValidator
}

// New builds the provider factory for
// buildCommit and external dependencies.
//
// Callstack: start > [provider] > handlers
//
// Called by:
//
//	main (main.go)
//
// What it does:
//  1. Returns a factory that creates mwanProvider
//     with buildCommit and deps.
//  2. Empty buildCommit rejects mwan_release
//     reads so assets stay tied to a build.
//
// Example:
//
//	A binary stamped with "b5778cd" accepts
//	mwan_release reads for that commit.
func New(buildCommit string, deps Dependencies) func() provider.Provider {
	return func() provider.Provider {
		return &mwanProvider{
			buildCommit: buildCommit,
			deps:        deps,
		}
	}
}

func (p *mwanProvider) Metadata(
	_ context.Context,
	_ provider.MetadataRequest,
	resp *provider.MetadataResponse,
) {
	resp.TypeName = providerTypeName
	resp.Version = p.buildCommit
}

func (p *mwanProvider) Schema(
	_ context.Context,
	_ provider.SchemaRequest,
	resp *provider.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		Description: "The provider returns MWAN release and role configuration data. " +
			"It does not install files or manage services.",
		Attributes: map[string]schema.Attribute{
			"release_base_url": schema.StringAttribute{
				Optional: true,
				Description: "Asset URLs use <base>/<version>/<asset>. The default base is " +
					release.DefaultBaseURL + ".",
			},
		},
	}
}

// Configure reads provider settings and stores
// shared data for data sources.
//
// Callstack: start > [provider] > handlers
//
// Called by:
//
//	OpenTofu plugin framework
//
// Calls:
//   - req.Config.Get
//
// What it does:
//  1. Reads optional release_base_url from
//     provider config.
//  2. Rejects unknown values and defaults to
//     release.DefaultBaseURL when unset.
//  3. Stores commit, URL, and HTTP client in
//     resp.DataSourceData.
func (p *mwanProvider) Configure(
	ctx context.Context,
	req provider.ConfigureRequest,
	resp *provider.ConfigureResponse,
) {
	var config providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.ReleaseBaseURL.IsUnknown() {
		resp.Diagnostics.AddError(
			"Unknown provider configuration",
			"The release_base_url argument must be known when the provider is configured.",
		)

		return
	}

	baseURL := release.DefaultBaseURL
	if !config.ReleaseBaseURL.IsNull() {
		baseURL = config.ReleaseBaseURL.ValueString()
	}

	resp.DataSourceData = &providerData{
		buildCommit:    p.buildCommit,
		releaseBaseURL: baseURL,
		releaseClient:  p.deps.ReleaseClient,
		validator:      p.deps.Validator,
	}
}

// Resources registers the provider resource
// factories.
//
// Callstack: start > [provider] > resources
//
// Called by:
//
//	OpenTofu plugin framework
//
// Calls:
//   - networkConfigResource (config_resource.go)
//
// What it does:
//  1. Registers the mwan_network_config resource.
func (p *mwanProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		func() resource.Resource { return &networkConfigResource{} },
	}
}

// DataSources registers the provider data source
// factories.
//
// Callstack: start > [provider] > data sources
//
// Called by:
//
//	OpenTofu plugin framework
//
// Calls:
//   - releaseDataSource (release_data_source.go)
//   - roleDataSource (role_data_source.go)
//   - networkDataSource (document_data_source.go)
//
// What it does:
//  1. Registers mwan_release, mwan_role, and
//     mwan_network data sources.
func (p *mwanProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		func() datasource.DataSource { return &releaseDataSource{data: nil} },
		func() datasource.DataSource { return &roleDataSource{} },
		func() datasource.DataSource { return &networkDataSource{validator: p.deps.Validator} },
	}
}
