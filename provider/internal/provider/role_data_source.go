package provider

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"goodkind.io/mwan/packaging/stackspec"
	moduleschema "goodkind.io/mwan/daemon/yangpub/schema"
	"goodkind.io/mwan/install"
)

const (
	fileModeFormat = "%04o"

	attrPath    = "path"
	attrContent = "content"
	attrName    = "name"
)

type roleDataSource struct{}

type roleModel struct {
	Role             types.String           `tfsdk:"role"`
	BinaryPath       types.String           `tfsdk:"binary_path"`
	Files            []roleFileModel        `tfsdk:"files"`
	Units            []unitModel            `tfsdk:"units"`
	YangModules      []yangModuleModel      `tfsdk:"yang_modules"`
	SysrepoData      []sysrepoDataModel     `tfsdk:"sysrepo_data"`
	StackYangModules []stackYangModuleModel `tfsdk:"stack_yang_modules"`
}

type stackYangModuleModel struct {
	Name     types.String `tfsdk:"name"`
	Revision types.String `tfsdk:"revision"`
	Path     types.String `tfsdk:"path"`
	Features []string     `tfsdk:"features"`
}

type unitModel struct {
	Name    types.String `tfsdk:"name"`
	Enabled types.Bool   `tfsdk:"enabled"`
	Active  types.Bool   `tfsdk:"active"`
	Files   []string     `tfsdk:"files"`
}

type sysrepoDataModel struct {
	Datastore types.String `tfsdk:"datastore"`
	Module    types.String `tfsdk:"module"`
	Content   types.String `tfsdk:"content"`
}

type roleFileModel struct {
	Path    types.String `tfsdk:"path"`
	Content types.String `tfsdk:"content"`
	Mode    types.String `tfsdk:"mode"`
}

type yangModuleModel struct {
	File     types.String `tfsdk:"file"`
	Path     types.String `tfsdk:"path"`
	Content  types.String `tfsdk:"content"`
	Mode     types.String `tfsdk:"mode"`
	Features []string     `tfsdk:"features"`
	Update   types.Bool   `tfsdk:"update"`
}

func (d *roleDataSource) Metadata(
	_ context.Context,
	req datasource.MetadataRequest,
	resp *datasource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_role"
}

func roleNames() []string {
	roles := install.Roles()

	names := make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, string(role))
	}

	return names
}

func (d *roleDataSource) Schema(
	_ context.Context,
	_ datasource.SchemaRequest,
	resp *datasource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		Description: "The data source returns role files, service settings, YANG modules, " +
			"and sysrepo imports from the shared host provisioning definitions.",
		Attributes: map[string]schema.Attribute{
			"role": schema.StringAttribute{
				Required:    true,
				Description: "Select the wan role.",
				Validators:  []validator.String{stringvalidator.OneOf(roleNames()...)},
			},
			"files": roleFilesAttribute(),
			"binary_path": schema.StringAttribute{
				Computed:    true,
				Description: "The service commands execute mwan-daemon at this path.",
			},
			"units":              roleUnitsAttribute(),
			"sysrepo_data":       roleSysrepoDataAttribute(),
			"stack_yang_modules": stackYangModulesAttribute(),
			"yang_modules":       roleYangModulesAttribute(),
		},
	}
}

func roleFilesAttribute() schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		Computed:    true,
		Description: "The data source lists files in installation order with absolute paths.",
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				attrPath: schema.StringAttribute{
					Computed:    true,
					Description: "The destination path is absolute.",
				},
				attrContent: schema.StringAttribute{
					Computed:    true,
					Description: "The value contains the file content.",
				},
				"mode": schema.StringAttribute{
					Computed:    true,
					Description: "The file mode uses four octal digits, such as 0644.",
				},
			},
		},
	}
}

func roleSysrepoDataAttribute() schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		Computed: true,
		Description: "The data source returns sysrepo imports in order for the wan role. " +
			"The data source returns an empty list for other roles.",
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				"datastore": schema.StringAttribute{
					Computed:    true,
					Description: "The datastore is startup or running.",
				},
				"module": schema.StringAttribute{
					Computed:    true,
					Description: "The import configures this sysrepo module.",
				},
				attrContent: schema.StringAttribute{
					Computed:    true,
					Description: "The value contains the XML configuration to import.",
				},
			},
		},
	}
}

func roleYangModulesAttribute() schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		Computed: true,
		Description: "The data source returns YANG modules in installation order for the wan role. " +
			"The data source returns an empty list for other roles.",
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				"file": schema.StringAttribute{
					Computed:    true,
					Description: "The filename includes the YANG module revision.",
				},
				attrPath: schema.StringAttribute{
					Computed:    true,
					Description: "The module destination path is absolute.",
				},
				attrContent: schema.StringAttribute{
					Computed:    true,
					Description: "The value contains the YANG module source.",
				},
				"mode": schema.StringAttribute{
					Computed:    true,
					Description: "The file mode uses four octal digits.",
				},
				"features": schema.ListAttribute{
					Computed:    true,
					ElementType: types.StringType,
					Description: "Host provisioning enables these YANG features in sysrepo.",
				},
				"update": schema.BoolAttribute{
					Computed:    true,
					Description: "The value permits replacement of a different installed module revision.",
				},
			},
		},
	}
}

// Read loads host files, YANG modules, systemd
// units, and sysrepo imports for a role.
//
// Callstack: start > provider > [role data]
//
// Called by:
//
//	OpenTofu plugin framework
//
// Calls:
//   - install.For (install.go)
//   - readRoleFiles (role_data_source.go)
//   - readRoleYangModules (role_data_source.go)
//   - Spec.Units (install.go)
//   - readRoleSysrepoData (role_data_source.go)
//   - stackYangModuleModels (role_data_source.go)
//   - roleUnitModels (role_data_source.go)
//
// What it does:
//  1. Looks up the requested install role spec.
//  2. Loads embedded files, YANG modules, units,
//     and sysrepo imports.
//  3. Saves binary path, stack YANG modules, and
//     role data into state.
func (d *roleDataSource) Read(
	ctx context.Context,
	req datasource.ReadRequest,
	resp *datasource.ReadResponse,
) {
	var model roleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &model)...)
	if resp.Diagnostics.HasError() {
		return
	}

	spec, known := install.For(install.Role(model.Role.ValueString()))
	if !known {
		resp.Diagnostics.AddError(
			"Unknown role",
			fmt.Sprintf("The role %q does not exist.", model.Role.ValueString()),
		)

		return
	}

	files, filesLoaded := readRoleFiles(spec, &resp.Diagnostics)
	if !filesLoaded {
		return
	}

	yangModules, yangLoaded := readRoleYangModules(spec, &resp.Diagnostics)
	if !yangLoaded {
		return
	}

	units, err := spec.Units()
	if err != nil {
		resp.Diagnostics.AddError("Cannot read the units", err.Error())

		return
	}

	sysrepoData, sysrepoLoaded := readRoleSysrepoData(spec, &resp.Diagnostics)
	if !sysrepoLoaded {
		return
	}

	model.Files = files
	model.YangModules = yangModules
	model.StackYangModules = stackYangModuleModels(spec)
	model.BinaryPath = types.StringValue(install.BinaryPath)
	model.Units = roleUnitModels(units)
	model.SysrepoData = sysrepoData

	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

func readRoleFiles(spec install.Spec, diagnostics *diag.Diagnostics) ([]roleFileModel, bool) {
	files := make([]roleFileModel, 0, len(spec.Files))
	for _, file := range spec.Files {
		content, err := install.Read(file.Embedded)
		if err != nil {
			diagnostics.AddError("Cannot read an embedded file", err.Error())

			return nil, false
		}

		files = append(files, newRoleFile(file.Dest, content))
	}

	return files, true
}

func readRoleYangModules(
	spec install.Spec,
	diagnostics *diag.Diagnostics,
) ([]yangModuleModel, bool) {
	modules := make([]yangModuleModel, 0, len(moduleschema.Modules()))
	if !spec.Schema {
		return modules, true
	}

	for _, module := range moduleschema.Modules() {
		content, err := moduleschema.Read(module.File)
		if err != nil {
			diagnostics.AddError("Cannot read an embedded YANG module", err.Error())

			return nil, false
		}

		path := filepath.Join(moduleschema.InstallDir, module.File)

		features := module.Features
		if features == nil {
			features = []string{}
		}

		modules = append(
			modules,
			yangModuleModel{
				File:    types.StringValue(module.File),
				Path:    types.StringValue(path),
				Content: types.StringValue(string(content)),
				Mode: types.StringValue(
					fmt.Sprintf(fileModeFormat, moduleschema.FileMode.Perm()),
				),
				Features: features,
				Update:   types.BoolValue(module.Update),
			},
		)
	}

	return modules, true
}

func readRoleSysrepoData(
	spec install.Spec,
	diagnostics *diag.Diagnostics,
) ([]sysrepoDataModel, bool) {
	var policy []byte
	if spec.Schema {
		var err error
		policy, err = install.NACMPolicy()
		if err != nil {
			diagnostics.AddError("Cannot read the sysrepo data", err.Error())

			return nil, false
		}
	}

	imports := spec.SysrepoImports(policy)

	data := make([]sysrepoDataModel, 0, len(imports))
	for _, entry := range imports {
		data = append(
			data,
			sysrepoDataModel{
				Datastore: types.StringValue(string(entry.Datastore)),
				Module:    types.StringValue(entry.Module),
				Content:   types.StringValue(string(entry.Content)),
			},
		)
	}

	return data, true
}

func roleUnitsAttribute() schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		Computed: true,
		Description: "The list includes role services and system services that read installed files. " +
			"It uses concrete systemd unit names.",
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				attrName: schema.StringAttribute{
					Computed:    true,
					Description: "The name identifies a systemd unit.",
				},
				"enabled": schema.BoolAttribute{
					Computed:    true,
					Description: "The value specifies the desired service enablement state.",
				},
				"active": schema.BoolAttribute{
					Computed: true,
					Description: "The value specifies the desired active state. " +
						"It is false for a oneshot unit without RemainAfterExit.",
				},
				"files": schema.ListAttribute{
					Computed:    true,
					ElementType: types.StringType,
					Description: "These installation paths configure the service.",
				},
			},
		},
	}
}

func roleUnitModels(units []install.Unit) []unitModel {
	models := make([]unitModel, 0, len(units))
	for _, unit := range units {
		models = append(
			models,
			unitModel{
				Name:    types.StringValue(unit.Name),
				Enabled: types.BoolValue(unit.Enabled),
				Active:  types.BoolValue(unit.Active),
				Files:   unit.Files,
			},
		)
	}

	return models
}

func stackYangModulesAttribute() schema.ListNestedAttribute {
	return schema.ListNestedAttribute{
		Computed: true,
		Description: "The data source returns package YANG modules in installation order " +
			"for the wan role. The stack packages supply these files.",
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				attrName: schema.StringAttribute{
					Computed:    true,
					Description: "Sysrepo installs the module with this name.",
				},
				"revision": schema.StringAttribute{
					Computed:    true,
					Description: "Sysrepo installs this schema revision.",
				},
				attrPath: schema.StringAttribute{
					Computed:    true,
					Description: "The stack package installs the schema file at this absolute path.",
				},
				"features": schema.ListAttribute{
					Computed:    true,
					ElementType: types.StringType,
					Description: "Sysrepo enables these features when installing the module. " +
						"An empty list enables no features.",
				},
			},
		},
	}
}

func stackYangModuleModels(spec install.Spec) []stackYangModuleModel {
	if !spec.Schema {
		return []stackYangModuleModel{}
	}

	stackModules := stackspec.RousetteYangModules()

	models := make([]stackYangModuleModel, 0, len(stackModules))
	for _, module := range stackModules {
		models = append(
			models,
			stackYangModuleModel{
				Name:     types.StringValue(module.Name),
				Revision: types.StringValue(module.Revision),
				Path:     types.StringValue(module.Path()),
				Features: module.Features,
			},
		)
	}

	return models
}

func newRoleFile(path string, content []byte) roleFileModel {
	return roleFileModel{
		Path:    types.StringValue(path),
		Content: types.StringValue(string(content)),
		Mode:    types.StringValue(fmt.Sprintf(fileModeFormat, install.FileMode.Perm())),
	}
}
