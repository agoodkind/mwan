package provider

// The mwan_network data source validates network documents during OpenTofu
// planning and exposes canonical JSON plus planned interface and rule maps.
//
// Example:
//
//	JSONC content -> compact canonical_content + planned interface maps

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"goodkind.io/mwan/daemon/networkjson"
)

const (
	invalidDocumentSummary      = "Invalid network document"
	invalidSchemaSummary        = "Invalid network schema"
	invalidConfigurationSummary = "Invalid network configuration"
	schemaUnavailableSummary    = "Network schema unavailable"
)

type networkDataSource struct {
	validator DocumentValidator
}

type networkDataSourceModel struct {
	networkMaps

	Content          types.String `tfsdk:"content"`
	CanonicalContent types.String `tfsdk:"canonical_content"`
}

func (d *networkDataSource) Metadata(
	_ context.Context,
	req datasource.MetadataRequest,
	resp *datasource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_network"
}

func (d *networkDataSource) Schema(
	_ context.Context,
	_ datasource.SchemaRequest,
	resp *datasource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		Description: "The data source validates known network content against the YANG schema during planning. " +
			"The data source returns canonical JSON and configured maps.",
		Attributes: map[string]schema.Attribute{
			attrContent: schema.StringAttribute{
				Required:    true,
				Description: "The content attribute contains the network document as RFC 7951 JSON.",
			},
			"canonical_content": schema.StringAttribute{
				Computed: true,
				Description: "The canonical_content attribute contains compact JSON with sorted object members " +
					"and arrays in the source order.",
			},
			"interfaces": schema.MapAttribute{
				Computed:    true,
				ElementType: networkInterfaceType(),
				Description: interfacesDescription,
			},
			"routes": schema.MapAttribute{
				Computed:    true,
				ElementType: networkRouteType(),
				Description: routesDescription,
			},
			"provider_defaults": schema.MapAttribute{
				Computed:    true,
				ElementType: networkProviderDefaultType(),
				Description: providerDefaultsDescription,
			},
			"policy_rules": schema.MapAttribute{
				Computed:    true,
				ElementType: networkPolicyRuleType(),
				Description: policyRulesDescription,
			},
			"firewall_chains": schema.MapAttribute{
				Computed:    true,
				ElementType: networkFirewallChainType(),
				Description: firewallChainsDescription,
			},
			"firewall_rules": schema.MapAttribute{
				Computed:    true,
				ElementType: networkFirewallRuleType(),
				Description: firewallRulesDescription,
			},
			"firewall_sets": schema.MapAttribute{
				Computed:    true,
				ElementType: networkFirewallSetType(),
				Description: firewallSetsDescription,
			},
		},
	}
}

// Configure attaches the shared document
// validator from provider data.
//
// Callstack: start > provider > [network data]
//
// Called by:
//
//	OpenTofu plugin framework
//
// What it does:
//  1. Returns early when req.ProviderData is nil.
//  2. Extracts the configured DocumentValidator
//     from providerData.
func (d *networkDataSource) Configure(
	_ context.Context,
	req datasource.ConfigureRequest,
	resp *datasource.ConfigureResponse,
) {
	if req.ProviderData == nil {
		return
	}

	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected provider data",
			fmt.Sprintf("got %T", req.ProviderData),
		)

		return
	}

	if data.validator != nil {
		d.validator = data.validator
	}
}

// Schema and JSON failures return the underlying error because summaries
// identify the failure stage.
func networkLoadFailure(err error) (bool, string, string) {
	if validationErr, ok := errors.AsType[*DocumentValidationError](err); ok {
		detail := validationErr.Error()

		switch validationErr.Kind {
		case DocumentErrorSchemaUnavailable:
			return false, schemaUnavailableSummary, detail
		case DocumentErrorInvalidSchema:
			return true, invalidSchemaSummary, detail
		case DocumentErrorInvalidJSON:
			return true, invalidDocumentSummary, detail
		case DocumentErrorInvalidConfig:
			return true, invalidConfigurationSummary, detail
		}
	}

	return true, invalidConfigurationSummary, err.Error()
}

// Read validates the network document and builds
// canonical JSON and planned maps.
//
// Callstack: start > provider > [network data]
//
// Called by:
//
//	OpenTofu plugin framework
//
// Calls:
//   - networkjson.StripComments (jsonc.go)
//   - networkjson.CanonicalizeStandard
//     (canonical.go)
//   - DocumentValidator.ValidateAndDecode
//     (ports.go)
//   - networkLoadFailure
//     (document_data_source.go)
//   - newNetworkMaps (maps.go)
//
// What it does:
//  1. Strips comments and builds canonical JSON
//     from the content attribute.
//  2. Validates and decodes the document against
//     the embedded YANG schema.
//  3. Rejects invalid provider entries and writes
//     canonical JSON and planned maps to state.
func (d *networkDataSource) Read(
	ctx context.Context,
	req datasource.ReadRequest,
	resp *datasource.ReadResponse,
) {
	var model networkDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &model)...)
	if resp.Diagnostics.HasError() {
		return
	}

	contentPath := path.Root(attrContent)
	content := []byte(model.Content.ValueString())

	standard, err := networkjson.StripComments(content)
	if err != nil {
		resp.Diagnostics.AddAttributeError(
			contentPath,
			invalidDocumentSummary,
			fmt.Sprintf("canonicalize: %v", err),
		)

		return
	}

	canonical, err := networkjson.CanonicalizeStandard(standard)
	if err != nil {
		resp.Diagnostics.AddAttributeError(contentPath, invalidDocumentSummary, err.Error())

		return
	}

	if d.validator == nil {
		resp.Diagnostics.AddError(
			schemaUnavailableSummary,
			"The provider has no configured network document validator.",
		)

		return
	}

	config, err := d.validator.ValidateAndDecode(standard)
	if err != nil {
		isAttrErr, summary, detail := networkLoadFailure(err)
		if isAttrErr {
			resp.Diagnostics.AddAttributeError(contentPath, summary, detail)
		} else {
			resp.Diagnostics.AddError(summary, detail)
		}

		return
	}

	for _, rejection := range config.Rejected {
		resp.Diagnostics.AddAttributeError(
			contentPath,
			"Rejected provider entry",
			fmt.Sprintf("Interface %s: %v", rejection.Interface, rejection.Err),
		)
	}

	if resp.Diagnostics.HasError() {
		return
	}

	maps, diagnostics := newNetworkMaps(ctx, config)
	resp.Diagnostics.Append(diagnostics...)
	if resp.Diagnostics.HasError() {
		return
	}

	model.CanonicalContent = types.StringValue(string(canonical))
	model.networkMaps = maps
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}
