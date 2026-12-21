package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// distributionPackages are non-base Debian runtime libraries bundled into the
// stack archive so deployment does not depend on repository point releases.
var distributionPackages = []string{
	"libdocopt0",
	"libfmt10",
	"libspdlog1.15",
}

var errDownloadedFile = errors.New("apt-get download did not leave exactly one .deb")

func debFileName(name string, version string, arch string) string {
	_, withoutEpoch, hasEpoch := strings.Cut(version, ":")
	if !hasEpoch {
		withoutEpoch = version
	}

	return name + "_" + withoutEpoch + "_" + arch + ".deb"
}

func (b *builder) downloadDistribution(ctx context.Context) error {
	for _, pkgName := range distributionPackages {
		dir := filepath.Join(buildRoot, "pkgs", pkgName)
		if err := os.RemoveAll(dir); err != nil {
			return b.fail(ctx, "clear package dir", err, slog.String("path", dir))
		}

		if err := os.MkdirAll(dir, sourceDirMode); err != nil {
			return b.fail(ctx, "create package dir", err, slog.String("path", dir))
		}

		download := cmd(programAptGet, "download", pkgName).in(dir).with(aptEnv...)
		if err := b.run(ctx, download); err != nil {
			return err
		}

		downloaded, err := filepath.Glob(filepath.Join(dir, "*.deb"))
		if err != nil {
			return b.fail(ctx, "list downloaded package", err, slog.String("dir", dir))
		}

		if len(downloaded) != 1 {
			return b.fail(
				ctx,
				"list downloaded package",
				errDownloadedFile,
				slog.String("dir", dir),
			)
		}

		name, version, err := b.debIdentity(ctx, downloaded[0])
		if err != nil {
			return err
		}

		target := filepath.Join(dir, debFileName(name, version, b.arch))
		if downloaded[0] != target {
			if err := os.Rename(downloaded[0], target); err != nil {
				return b.fail(
					ctx,
					"rename downloaded package",
					err,
					slog.String("path", downloaded[0]),
				)
			}
		}
	}

	b.log.InfoContext(
		ctx,
		"wanconfigstack: distribution packages downloaded",
		"count",
		len(distributionPackages),
	)

	return nil
}
