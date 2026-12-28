package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"goodkind.io/mwan/packaging/stackspec"
)

// manifestName is the bundle member that lists every package it carries.
const manifestName = "manifest.txt"

var (
	errDuplicatePackage = errors.New("two built packages match the same runtime package slot")
	errMissingPackage   = errors.New("a runtime package slot has no built .deb")

	libyangRuntimePattern    = regexp.MustCompile(`^libyang[0-9]+$`)
	libsysrepoRuntimePattern = regexp.MustCompile(`^libsysrepo[0-9]+$`)
)

// runtimeSlot defines one required runtime package in the bundle without
// hardcoding upstream package versions or shared-library SONAME digits.
type runtimeSlot struct {
	label   string
	matches func(name string) bool
}

func exactPackageName(want string) func(string) bool {
	return func(name string) bool {
		return name == want
	}
}

func runtimeSlots() []runtimeSlot {
	slots := []runtimeSlot{
		{label: "libyang<soversion>", matches: libyangRuntimePattern.MatchString},
		{label: "libsysrepo<soversion>", matches: libsysrepoRuntimePattern.MatchString},
		{label: "sysrepo-tools", matches: exactPackageName("sysrepo-tools")},
	}

	for _, comp := range components {
		if comp.how != packagingNfpm {
			continue
		}

		pkgName := "mwan-wanconfig-" + comp.name
		slots = append(slots, runtimeSlot{label: pkgName, matches: exactPackageName(pkgName)})
	}

	for _, pkgName := range distributionPackages {
		slots = append(slots, runtimeSlot{label: pkgName, matches: exactPackageName(pkgName)})
	}

	return slots
}

func matchRuntimeSlot(slots []runtimeSlot, pkgName string) (string, bool) {
	for _, slot := range slots {
		if slot.matches(pkgName) {
			return slot.label, true
		}
	}

	return "", false
}

// bundleMember is one package in the bundle.
type bundleMember struct {
	name    string
	version string
	path    string
	sha256  string
}

// bundle collects the runtime packages into wanconfig-stack_linux_ARCH.tar.gz
// under the output directory, with a manifest listing each package's name,
// version, architecture, and sha256.
func (b *builder) bundle(ctx context.Context) error {
	members, err := b.runtimeMembers(ctx)
	if err != nil {
		return err
	}

	target := filepath.Join(b.outDir, "wanconfig-stack_linux_"+b.arch+".tar.gz")
	text := manifest(b.arch, members)
	b.log.InfoContext(ctx, "wanconfigstack: bundle", "path", target, "manifest", text)
	file, err := os.Create(target)
	if err != nil {
		return b.fail(ctx, "create bundle", err, slog.String("path", target))
	}

	if err := b.writeBundle(ctx, file, text, members); err != nil {
		_ = file.Close()

		return err
	}

	if err := file.Close(); err != nil {
		return b.fail(ctx, "close bundle", err, slog.String("path", target))
	}

	return nil
}

// runtimeMembers finds the built .deb of every runtime package.
func (b *builder) runtimeMembers(ctx context.Context) ([]bundleMember, error) {
	debs, err := filepath.Glob(filepath.Join(buildRoot, "pkgs", "*", "*.deb"))
	if err != nil {
		return nil, b.fail(ctx, "list built packages", err)
	}

	return b.collectRuntimeMembers(ctx, debs)
}

// collectRuntimeMembers reads each built package's identity and keeps the
// runtime ones, refusing duplicate slots and naming every missing slot.
func (b *builder) collectRuntimeMembers(
	ctx context.Context,
	debs []string,
) ([]bundleMember, error) {
	slots := runtimeSlots()
	members := []bundleMember{}
	found := map[string]string{}

	for _, debPath := range debs {
		name, version, err := b.debIdentity(ctx, debPath)
		if err != nil {
			return nil, err
		}

		slotLabel, ok := matchRuntimeSlot(slots, name)
		if !ok {
			continue
		}

		if previous, exists := found[slotLabel]; exists {
			return nil, b.fail(
				ctx,
				"collect runtime packages",
				errDuplicatePackage,
				slog.String("slot", slotLabel),
				slog.String("package", name),
				slog.String("first", previous),
				slog.String("second", debPath),
			)
		}

		found[slotLabel] = debPath
		sum, err := b.fileSHA256(ctx, debPath)
		if err != nil {
			return nil, err
		}

		members = append(
			members,
			bundleMember{name: name, version: version, path: debPath, sha256: sum},
		)
	}

	missing := []string{}

	for _, slot := range slots {
		if _, ok := found[slot.label]; !ok {
			missing = append(missing, slot.label)
		}
	}

	if len(missing) > 0 {
		return nil, b.fail(
			ctx,
			"collect runtime packages",
			errMissingPackage,
			slog.String("missing", strings.Join(missing, " ")),
		)
	}

	slices.SortFunc(members, func(x, y bundleMember) int { return strings.Compare(x.name, y.name) })

	return members, nil
}

// manifest renders the bundle manifest: one line per package.
func manifest(arch string, members []bundleMember) string {
	var out strings.Builder
	out.WriteString("# package version architecture sha256 file\n")

	for _, member := range members {
		fmt.Fprintf(
			&out,
			"%s %s %s %s %s/%s\n",
			member.name,
			member.version,
			arch,
			member.sha256,
			stackspec.MemberDir,
			filepath.Base(member.path),
		)
	}

	return out.String()
}

// writeBundle writes the manifest and the packages as a gzip tar with fixed
// ownership and timestamps, so the same packages give the same bytes.
func (b *builder) writeBundle(
	ctx context.Context,
	out io.Writer,
	manifestText string,
	members []bundleMember,
) error {
	gzipWriter := gzip.NewWriter(out)
	tarWriter := tar.NewWriter(gzipWriter)
	if err := b.writeMember(ctx, tarWriter, manifestName, []byte(manifestText)); err != nil {
		return err
	}

	for _, member := range members {
		content, err := os.ReadFile(member.path)
		if err != nil {
			return b.fail(ctx, "read package", err, slog.String("path", member.path))
		}

		memberPath := stackspec.MemberDir + "/" + filepath.Base(member.path)
		if err := b.writeMember(ctx, tarWriter, memberPath, content); err != nil {
			return err
		}
	}

	if err := tarWriter.Close(); err != nil {
		return b.fail(ctx, "close tar", err)
	}

	if err := gzipWriter.Close(); err != nil {
		return b.fail(ctx, "close gzip", err)
	}

	return nil
}

func (b *builder) writeMember(
	ctx context.Context,
	tarWriter *tar.Writer,
	name string,
	content []byte,
) error {
	if err := tarWriter.WriteHeader(&tar.Header{
		Name: name,
		Mode: sourceDefaultMode,
		Size: int64(len(content)),
	}); err != nil {
		return b.fail(ctx, "write member header", err, slog.String("member", name))
	}

	if _, err := tarWriter.Write(content); err != nil {
		return b.fail(ctx, "write member", err, slog.String("member", name))
	}

	return nil
}

func (b *builder) fileSHA256(ctx context.Context, path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", b.fail(ctx, "open file", err, slog.String("path", path))
	}

	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", b.fail(ctx, "hash file", err, slog.String("path", path))
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}
