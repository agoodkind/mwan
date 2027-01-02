package boot

// Early-boot link setup validates WANCONFIG and writes udev .link files for
// MWAN-managed physical interfaces.
//
// Example:
//
//	Running mwan-daemon link-setup validates /etc/mwan/network.json, installs
//	10-mwan-*.link files in /etc/systemd/network, and returns a LinkSetupReport.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/linkboot"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/networkstore"
)

// Options supplies the WANCONFIG document source
// and YANG schema directory. When Backend is set,
// RunDir loads from Backend instead of NetworkPath.
type Options struct {
	NetworkPath string
	SchemaDir   string
	Backend     networkstore.Backend
}

// LinkSetupReport records the outcome of early-boot udev .link reconciliation.
type LinkSetupReport struct {
	OK           bool     `json:"ok"`
	UnitDir      string   `json:"unit_dir"`
	FilesWritten []string `json:"files_written"`
	Links        []string `json:"links"`
	Error        string   `json:"error,omitempty"`
}

// WriteText preserves silent standard output in plain text mode.
//
// Example:
//
//	Running mwan-daemon link-setup without --json writes no lines to stdout
//	while mwan-daemon --json link-setup encodes LinkSetupReport as JSON.
func (LinkSetupReport) WriteText(io.Writer) error {
	return nil
}

// TableHeaders returns CSV and TSV column names for LinkSetupReport.
//
// Example:
//
//	["ok", "unit_dir", "files_written", "links", "error"]
func (LinkSetupReport) TableHeaders() []string {
	return []string{"ok", "unit_dir", "files_written", "links", "error"}
}

// TableRows returns one tabular row summarizing reconciled link files.
//
// Example:
//
//	[["true", "/etc/systemd/network", "10-mwan-abc.link", "ownedboot0", ""]]
func (report LinkSetupReport) TableRows() [][]string {
	return [][]string{
		{
			strconv.FormatBool(report.OK),
			report.UnitDir,
			strings.Join(report.FilesWritten, ";"),
			strings.Join(report.Links, ";"),
			report.Error,
		},
	}
}

// Run writes udev .link files into the default host directory.
//
// CLI subcommands call Run during host provisioning to validate WANCONFIG
// and apply udev .link files under /etc/systemd/network. It delegates to
// RunDir with linkboot.DefaultUnitDir.
//
// Example:
//
//	Running link-setup on a gateway host validates /etc/mwan/network.json
//	and installs updated udev .link files for wan0 in /etc/systemd/network.
func Run(ctx context.Context, options Options) (LinkSetupReport, error) {
	return RunDir(ctx, options, linkboot.DefaultUnitDir)
}

// RunDir validates WANCONFIG and writes udev .link files into unitDir.
//
// Tests pass a temporary directory to inspect generated files without
// modifying host units.
//
// Example:
//
//	Calling RunDir with a temporary folder renders udev .link files for
//	ownedboot0 in that directory.
func RunDir(
	ctx context.Context,
	options Options,
	unitDir string,
) (LinkSetupReport, error) {
	if options.NetworkPath == "" {
		options.NetworkPath = networkjson.DefaultPath
	}

	if options.SchemaDir == "" {
		options.SchemaDir = networkjson.DefaultSchemaDir
	}

	report := LinkSetupReport{
		OK:           false,
		UnitDir:      unitDir,
		FilesWritten: []string{},
		Links:        []string{},
		Error:        "",
	}

	logger := slog.Default().With("component", "link-setup")

	var (
		loaded *networkjson.Config
		err    error
	)

	source := options.NetworkPath
	if options.Backend != nil {
		source = options.Backend.Source()
		loaded, err = networkload.LoadFromBackend(ctx, options.Backend, options.SchemaDir)
	} else {
		loaded, err = networkload.LoadContext(ctx, options.NetworkPath, options.SchemaDir)
	}

	if err != nil {
		logger.ErrorContext(
			ctx,
			"link-setup: load network configuration failed",
			"path",
			source,
			"err",
			err,
		)
		loadErr := fmt.Errorf("load network configuration: %w", err)
		report.Error = loadErr.Error()

		return report, loadErr
	}

	for _, rejected := range loaded.Rejected {
		logger.ErrorContext(
			ctx,
			"link-setup: provider entry rejected; continuing with remaining providers",
			"path",
			options.NetworkPath,
			"interface",
			rejected.Interface,
			"provider",
			rejected.Provider,
			"err",
			rejected.Err,
		)
	}

	report.Links = ownedPhysicalLinks(loaded.Connections)

	_, changed, err := writeInterfaceConfigDir(ctx, logger, loaded, unitDir)
	if err != nil {
		report.Error = err.Error()

		return report, err
	}

	if changed != nil {
		report.FilesWritten = changed
	}

	report.OK = true

	return report, nil
}

// WriteInterfaceConfig renders udev .link files from loaded.
//
// It targets linkboot.DefaultUnitDir.
//
// Example:
//
//	Startup calls WriteInterfaceConfig after loading /etc/mwan/network.json
//	so renamed WAN links receive current udev .link files.
func WriteInterfaceConfig(
	ctx context.Context,
	log *slog.Logger,
	loaded *networkjson.Config,
) ([]networkjson.Rejection, error) {
	rejected, _, err := writeInterfaceConfigDir(ctx, log, loaded, linkboot.DefaultUnitDir)

	return rejected, err
}

func writeInterfaceConfigDir(
	ctx context.Context,
	log *slog.Logger,
	loaded *networkjson.Config,
	unitDir string,
) ([]networkjson.Rejection, []string, error) {
	if loaded == nil {
		return nil, []string{}, nil
	}

	if err := linkboot.ValidateDir(unitDir, loaded.Connections); err != nil {
		log.ErrorContext(ctx, "owned link name validation failed", "err", err)

		return nil, nil, fmt.Errorf("validate owned link names: %w", err)
	}

	changed, err := linkboot.WriteDir(unitDir, loaded.Connections)
	if err != nil {
		log.ErrorContext(ctx, "owned link name write failed", "err", err)

		return nil, nil, fmt.Errorf("write owned link names: %w", err)
	}

	return loaded.Rejected, changed, nil
}

func ownedPhysicalLinks(connections []interfaceintent.Connection) []string {
	links := []string{}

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN || connection.Link == nil ||
			connection.Link.Kind != interfaceintent.KindPhysical {
			continue
		}

		if connection.Link.Match.HardwareAddress == "" {
			continue
		}

		links = append(links, connection.Name)
	}

	slices.Sort(links)

	return links
}
