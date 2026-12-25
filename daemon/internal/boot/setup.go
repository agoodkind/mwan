package boot

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/linkboot"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

// Options supplies the WANCONFIG document path and YANG schema directory.
type Options struct {
	NetworkPath string
	SchemaDir   string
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
func Run(ctx context.Context, options Options) error {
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
) error {
	if options.NetworkPath == "" {
		options.NetworkPath = networkjson.DefaultPath
	}

	if options.SchemaDir == "" {
		options.SchemaDir = networkjson.DefaultSchemaDir
	}

	logger := slog.Default().With("component", "link-setup")
	loaded, err := networkload.Load(options.NetworkPath, options.SchemaDir)
	if err != nil {
		logger.ErrorContext(
			ctx,
			"link-setup: load network configuration failed",
			"path",
			options.NetworkPath,
			"err",
			err,
		)

		return fmt.Errorf("load network configuration: %w", err)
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

	if _, err := writeInterfaceConfigDir(ctx, logger, loaded, unitDir); err != nil {
		return err
	}

	return nil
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
	return writeInterfaceConfigDir(ctx, log, loaded, linkboot.DefaultUnitDir)
}

func writeInterfaceConfigDir(
	ctx context.Context,
	log *slog.Logger,
	loaded *networkjson.Config,
	unitDir string,
) ([]networkjson.Rejection, error) {
	if loaded == nil {
		return nil, nil
	}

	if err := linkboot.ValidateDir(unitDir, loaded.Connections); err != nil {
		log.ErrorContext(ctx, "owned link name validation failed", "err", err)

		return nil, fmt.Errorf("validate owned link names: %w", err)
	}

	if _, err := linkboot.WriteDir(unitDir, loaded.Connections); err != nil {
		log.ErrorContext(ctx, "owned link name write failed", "err", err)

		return nil, fmt.Errorf("write owned link names: %w", err)
	}

	return loaded.Rejected, nil
}
