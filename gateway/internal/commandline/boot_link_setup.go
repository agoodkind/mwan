package commandline

// Early-boot link setup reads WANCONFIG and writes udev .link files and
// systemd-networkd unit files before udev triggers device rules.
//
// Example:
//
//	mwan link-setup --network /etc/mwan/network.json
//	  --schema-dir /usr/local/share/wanconfig/yang

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"goodkind.io/mwan/gateway/connectionid"
	"goodkind.io/mwan/gateway/internal/commandline/commandopts"
	"goodkind.io/mwan/gateway/internal/linkboot"
	"goodkind.io/mwan/gateway/internal/networkd"
	"goodkind.io/mwan/gateway/networkjson"
	"goodkind.io/mwan/gateway/networkload"
)

type interfaceConfigTarget struct {
	unitDir string
	reload  func(context.Context) error
}

func runLinkSetup(ctx context.Context, options commandopts.LinkSetup, _ io.Writer) error {
	return runLinkSetupDir(ctx, options, networkd.DefaultUnitDir)
}

func runLinkSetupDir(
	ctx context.Context,
	options commandopts.LinkSetup,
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

func writeInterfaceConfig(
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

	preserveStatic := networkdNPTPreservation(loaded)
	retiring, err := networkd.ObsoleteLinkFiles(
		target.unitDir,
		loaded.Connections,
		tables,
		preserveStatic,
	)
	if err != nil {
		log.ErrorContext(ctx, "ifmgr: obsolete networkd name inspection failed", "err", err)

		return nil, fmt.Errorf("inspect obsolete networkd names: %w", err)
	}

	if err := linkboot.ValidateDir(target.unitDir, loaded.Connections, retiring...); err != nil {
		log.ErrorContext(ctx, "ifmgr: owned link name validation failed", "err", err)

		return nil, fmt.Errorf("validate owned link names: %w", err)
	}

	rejections, err := writeNetworkConfigDir(ctx, log, loaded, tables, preserveStatic, target)
	if err != nil {
		return rejections, err
	}

	if _, err := linkboot.WriteDir(target.unitDir, loaded.Connections); err != nil {
		log.ErrorContext(ctx, "ifmgr: owned link name write failed", "err", err)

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
			"ifmgr: writing networkd unit files failed",
			"dir",
			target.unitDir,
			"err",
			err,
		)

		return nil, fmt.Errorf("write networkd unit files: %w", err)
	}

	log.InfoContext(
		ctx,
		"ifmgr: networkd unit files written",
		"dir",
		target.unitDir,
		"changed",
		changed,
	)
	if len(changed) == 0 {
		return loaded.Rejected, nil
	}

	warnRenamedLinks(ctx, log, changed, loaded.Connections)
	if target.reload != nil {
		if err := target.reload(ctx); err != nil {
			log.ErrorContext(ctx, "ifmgr: reloading systemd-networkd failed", "err", err)

			return nil, fmt.Errorf("reload systemd-networkd: %w", err)
		}
	}

	return loaded.Rejected, nil
}
