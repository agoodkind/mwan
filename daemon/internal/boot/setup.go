package boot

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/linkboot"
	"goodkind.io/mwan/daemon/internal/networkd"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

// Options supplies the WANCONFIG document path and YANG schema directory.
type Options struct {
	NetworkPath string
	SchemaDir   string
}

type interfaceConfigTarget struct {
	unitDir string
	reload  func(context.Context) error
}

// Run writes udev .link and systemd-networkd unit files into the default
// host directory.
//
// CLI subcommands call Run during host provisioning to validate WANCONFIG
// and apply network units under /etc/systemd/network. It delegates to
// RunDir with networkd.DefaultUnitDir and reloads systemd-networkd when
// that service is active.
//
// Example:
//
//	Running link-setup on a gateway host validates /etc/mwan/network.json
//	and installs updated unit files for wan0 in /etc/systemd/network.
func Run(ctx context.Context, options Options) error {
	return RunDir(ctx, options, networkd.DefaultUnitDir)
}

// RunDir validates WANCONFIG and writes unit files into unitDir.
//
// Tests pass a temporary directory to inspect generated files without
// modifying host units. RunDir reloads systemd-networkd only when unitDir
// matches networkd.DefaultUnitDir.
//
// Example:
//
//	Calling RunDir with a temporary folder renders udev and networkd files
//	for wan0 without invoking systemctl reload.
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

	target := interfaceConfigTarget{unitDir: unitDir, reload: nil}
	if unitDir == networkd.DefaultUnitDir {
		target.reload = networkd.ReloadIfRunning
	}

	if _, err := writeInterfaceConfigDir(ctx, logger, loaded, target); err != nil {
		return err
	}

	return nil
}

// WriteInterfaceConfig renders networkd and udev link files from loaded.
//
// It targets networkd.DefaultUnitDir and reloads systemd-networkd when
// generated files change on disk.
//
// Example:
//
//	Startup calls WriteInterfaceConfig after loading /etc/mwan/network.json
//	so renamed WAN links receive current unit files before DHCP begins.
func WriteInterfaceConfig(
	ctx context.Context,
	log *slog.Logger,
	loaded *networkjson.Config,
) ([]networkjson.Rejection, error) {
	target := interfaceConfigTarget{
		unitDir: networkd.DefaultUnitDir,
		reload:  networkd.ReloadIfRunning,
	}

	return writeInterfaceConfigDir(ctx, log, loaded, target)
}

// NPTPreservation reports which connections require preserving static IPv6
// addresses in systemd-networkd because NPTv6 translates their prefix.
//
// writeInterfaceConfigDir passes the returned map to networkd.WriteDir and
// networkd.ObsoleteLinkFiles so unit rendering disables KeepConfiguration
// conflicts on NPTv6 provider links.
//
// Example:
//
//	An NPTv6 provider link enatt0 is marked true so networkd writes
//	KeepConfiguration=static in its rendered .network unit.
func NPTPreservation(loaded *networkjson.Config) map[connectionid.ID]bool {
	preserveStatic := make(map[connectionid.ID]bool)

	for id, provider := range loaded.WAN {
		if provider.TranslationV6 != nil && provider.TranslationV6.Mode == config.TranslationNPTv6 {
			preserveStatic[connectionid.ID(id)] = true
		}
	}

	return preserveStatic
}

func writeInterfaceConfigDir(
	ctx context.Context,
	log *slog.Logger,
	loaded *networkjson.Config,
	target interfaceConfigTarget,
) ([]networkjson.Rejection, error) {
	if loaded == nil {
		return nil, nil
	}

	tables := make(map[connectionid.ID]int, len(loaded.WAN))
	for id, provider := range loaded.WAN {
		tables[connectionid.ID(id)] = provider.TableID
	}

	preserveStatic := NPTPreservation(loaded)
	retiring, err := networkd.ObsoleteLinkFiles(
		target.unitDir,
		loaded.Connections,
		tables,
		preserveStatic,
	)
	if err != nil {
		log.ErrorContext(ctx, "obsolete networkd name inspection failed", "err", err)

		return nil, fmt.Errorf("inspect obsolete networkd names: %w", err)
	}

	if err := linkboot.ValidateDir(target.unitDir, loaded.Connections, retiring...); err != nil {
		log.ErrorContext(ctx, "owned link name validation failed", "err", err)

		return nil, fmt.Errorf("validate owned link names: %w", err)
	}

	rejections, err := writeNetworkConfigDir(ctx, log, loaded, tables, preserveStatic, target)
	if err != nil {
		return rejections, err
	}

	if _, err := linkboot.WriteDir(target.unitDir, loaded.Connections); err != nil {
		log.ErrorContext(ctx, "owned link name write failed", "err", err)

		return nil, fmt.Errorf("write owned link names: %w", err)
	}

	return rejections, nil
}

func writeNetworkConfigDir(
	ctx context.Context,
	log *slog.Logger,
	loaded *networkjson.Config,
	tables map[connectionid.ID]int,
	preserveStatic map[connectionid.ID]bool,
	target interfaceConfigTarget,
) ([]networkjson.Rejection, error) {
	if loaded == nil {
		return nil, nil
	}

	changed, err := networkd.WriteDir(target.unitDir, loaded.Connections, tables, preserveStatic)
	if err != nil {
		log.ErrorContext(
			ctx,
			"writing networkd unit files failed",
			"dir",
			target.unitDir,
			"err",
			err,
		)

		return nil, fmt.Errorf("write networkd unit files: %w", err)
	}

	log.InfoContext(ctx, "networkd unit files written", "dir", target.unitDir, "changed", changed)
	if len(changed) == 0 {
		return loaded.Rejected, nil
	}

	warnRenamedLinks(ctx, log, changed, loaded.Connections)
	if target.reload != nil {
		if err := target.reload(ctx); err != nil {
			log.ErrorContext(ctx, "reloading systemd-networkd failed", "err", err)

			return nil, fmt.Errorf("reload systemd-networkd: %w", err)
		}
	}

	return loaded.Rejected, nil
}
