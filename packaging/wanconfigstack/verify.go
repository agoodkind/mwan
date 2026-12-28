package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// verifyRoot is where the bundle under verification is unpacked.
const (
	verifyRoot        = "/verify"
	stackDebsDir      = "stack-debs"
	manifestFieldNum  = 5
	manifestNameIdx   = 0
	manifestSHA256Idx = 3
	manifestPathIdx   = 4
)

// verifyBinaries are the programs a gateway runs from the stack, with the
// argument that makes each print and exit. Each must start on a stock
// trixie system that installed only the bundle.
var verifyBinaries = []struct {
	program program
	arg     string
}{
	{program: programSysrepoctl, arg: "--version"},
	{program: programRousette, arg: "--help"},
}

var (
	errBundleMember         = errors.New("bundle member is neither the manifest nor a .deb")
	errMissingManifest      = errors.New("bundle does not contain manifest.txt")
	errMalformedManifest    = errors.New("manifest line does not have five fields")
	errNoCustomStackDebs    = errors.New("bundle manifest does not list any custom stack packages")
	errManifestMemberAbsent = errors.New("manifest package is missing from bundle archive")
	errManifestDigest       = errors.New("bundle package SHA-256 does not match manifest")
)

type manifestEntry struct {
	name   string
	sha256 string
	member string
}

// verify installs a bundle into a stock trixie container the way the
// gateway will, then proves the stack runs there: every package installs
// through apt, every shared library each stack binary needs resolves, and
// the datastore tool and the RESTCONF server both start.
func (b *builder) verify(ctx context.Context, bundlePath string) error {
	if err := b.unpackBundle(ctx, bundlePath, verifyRoot); err != nil {
		return err
	}

	debs, err := filepath.Glob(filepath.Join(verifyRoot, "debs", "*.deb"))
	if err != nil {
		return b.fail(ctx, "list bundle packages", err)
	}

	if len(debs) == 0 {
		return b.fail(ctx, "list bundle packages", errNoPackages, slog.String("bundle", bundlePath))
	}

	if err := b.run(ctx, cmd(programAptGet, "update").with(aptEnv...)); err != nil {
		return err
	}

	if err := b.aptInstall(ctx, debs...); err != nil {
		return err
	}

	owners, err := b.fileOwners(ctx)
	if err != nil {
		return err
	}

	if _, err := b.shlibDepends(ctx, stackPrefix, owners); err != nil {
		return err
	}

	for _, binary := range verifyBinaries {
		if err := b.run(ctx, cmd(binary.program, binary.arg)); err != nil {
			return err
		}
	}

	b.log.InfoContext(
		ctx,
		"wanconfigstack: bundle verified",
		"bundle",
		bundlePath,
		"packages",
		len(debs),
	)

	return nil
}

// unpackBundle extracts the bundle's packages under root/debs by their base
// name, so a member path can never land anywhere else. The manifest is read
// for its listing only.
func (b *builder) unpackBundle(ctx context.Context, bundlePath string, root string) error {
	file, err := os.Open(bundlePath)
	if err != nil {
		return b.fail(ctx, "open bundle", err, slog.String("path", bundlePath))
	}

	defer func() { _ = file.Close() }()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return b.fail(ctx, "read bundle", err, slog.String("path", bundlePath))
	}

	reader := tar.NewReader(gz)

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return b.fail(ctx, "read bundle member", err, slog.String("path", bundlePath))
		}

		if header.Name == manifestName {
			continue
		}

		if !strings.HasSuffix(header.Name, ".deb") || strings.Contains(header.Name, "..") {
			return b.fail(ctx, "unpack bundle", errBundleMember, slog.String("member", header.Name))
		}

		target := filepath.Join(root, "debs", filepath.Base(header.Name))
		if err := b.writeUnpacked(ctx, target, reader); err != nil {
			return err
		}
	}

	b.log.InfoContext(ctx, "wanconfigstack: bundle unpacked", "path", bundlePath, "dir", root)

	return nil
}

// Export only after the clean runtime environment accepts the bundle.
// Rename a complete copy rather than exposing a partial release archive.
func (b *builder) exportVerified(ctx context.Context, bundlePath string) error {
	if err := os.MkdirAll(b.outDir, 0o755); err != nil {
		return b.fail(ctx, "create export directory", err)
	}

	input, err := os.Open(bundlePath)
	if err != nil {
		return b.fail(ctx, "open verified bundle", err)
	}

	defer func() { _ = input.Close() }()
	output, err := os.CreateTemp(b.outDir, ".wanconfig-stack-*")
	if err != nil {
		return b.fail(ctx, "create bundle export", err)
	}

	defer func() { _ = os.Remove(output.Name()) }()
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()

		return b.fail(ctx, "copy verified bundle", err)
	}

	if err := output.Chmod(0o644); err != nil {
		_ = output.Close()

		return b.fail(ctx, "set bundle permissions", err)
	}

	if err := output.Close(); err != nil {
		return b.fail(ctx, "close bundle export", err)
	}

	target := filepath.Join(b.outDir, filepath.Base(bundlePath))
	if err := os.Rename(output.Name(), target); err != nil {
		return b.fail(ctx, "publish verified bundle", err)
	}

	if err := b.exportCustomDebs(ctx, bundlePath); err != nil {
		return err
	}

	b.log.InfoContext(ctx, "wanconfigstack: verified bundle exported", "path", target)

	return nil
}

// exportCustomDebs extracts each custom stack .deb from bundlePath into
// outDir/stack-debs/, excluding Debian runtime libraries in
// distributionPackages and verifying each file's SHA-256 against manifest.txt.
func (b *builder) exportCustomDebs(ctx context.Context, bundlePath string) error {
	entries, members, err := b.readBundleContents(ctx, bundlePath)
	if err != nil {
		return err
	}

	customEntries := make([]manifestEntry, 0, len(entries))
	for _, entry := range entries {
		if slices.Contains(distributionPackages, entry.name) {
			continue
		}

		customEntries = append(customEntries, entry)
	}

	if len(customEntries) == 0 {
		return b.fail(
			ctx,
			"export custom debs",
			errNoCustomStackDebs,
			slog.String("bundle", bundlePath),
		)
	}

	stageDir, err := os.MkdirTemp(b.outDir, ".stack-debs-*")
	if err != nil {
		return b.fail(ctx, "create custom deb stage dir", err)
	}

	defer func() { _ = os.RemoveAll(stageDir) }()

	for _, entry := range customEntries {
		payload, ok := members[entry.member]
		if !ok {
			return b.fail(
				ctx,
				"export custom deb",
				errManifestMemberAbsent,
				slog.String("member", entry.member),
			)
		}

		sum := sha256.Sum256(payload)
		actual := hex.EncodeToString(sum[:])
		if actual != entry.sha256 {
			return b.fail(
				ctx,
				"verify custom deb digest",
				errManifestDigest,
				slog.String("member", entry.member),
				slog.String("expected", entry.sha256),
				slog.String("actual", actual),
			)
		}

		dest := filepath.Join(stageDir, filepath.Base(entry.member))
		if err := os.WriteFile(dest, payload, 0o600); err != nil {
			return b.fail(ctx, "write custom deb", err, slog.String("path", dest))
		}

		if err := os.Chmod(dest, 0o644); err != nil {
			return b.fail(ctx, "chmod custom deb", err, slog.String("path", dest))
		}
	}

	if err := os.Chmod(stageDir, 0o755); err != nil {
		return b.fail(ctx, "chmod custom deb dir", err)
	}

	targetDir := filepath.Join(b.outDir, stackDebsDir)
	if err := os.RemoveAll(targetDir); err != nil {
		return b.fail(ctx, "clear previous custom deb dir", err, slog.String("path", targetDir))
	}

	if err := os.Rename(stageDir, targetDir); err != nil {
		return b.fail(ctx, "publish custom deb dir", err, slog.String("path", targetDir))
	}

	b.log.InfoContext(
		ctx,
		"wanconfigstack: custom debs exported",
		"dir",
		targetDir,
		"count",
		len(customEntries),
	)

	return nil
}

func (b *builder) readBundleContents(
	ctx context.Context,
	bundlePath string,
) ([]manifestEntry, map[string][]byte, error) {
	file, err := os.Open(bundlePath)
	if err != nil {
		return nil, nil, b.fail(
			ctx,
			"open bundle for custom deb export",
			err,
			slog.String("path", bundlePath),
		)
	}

	defer func() { _ = file.Close() }()

	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return nil, nil, b.fail(
			ctx,
			"decompress bundle for custom deb export",
			err,
			slog.String("path", bundlePath),
		)
	}

	defer func() { _ = gzipReader.Close() }()

	reader := tar.NewReader(gzipReader)
	members := map[string][]byte{}
	var manifestText string
	hasManifest := false

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, nil, b.fail(ctx, "read bundle entry", err, slog.String("path", bundlePath))
		}

		data, err := io.ReadAll(reader)
		if err != nil {
			return nil, nil, b.fail(
				ctx,
				"read bundle payload",
				err,
				slog.String("member", header.Name),
			)
		}

		if header.Name == manifestName {
			manifestText = string(data)
			hasManifest = true

			continue
		}

		if !strings.HasSuffix(header.Name, ".deb") || strings.Contains(header.Name, "..") {
			return nil, nil, b.fail(
				ctx,
				"validate bundle entry",
				errBundleMember,
				slog.String("member", header.Name),
			)
		}

		members[header.Name] = data
	}

	if !hasManifest {
		return nil, nil, b.fail(
			ctx,
			"read bundle manifest",
			errMissingManifest,
			slog.String("path", bundlePath),
		)
	}

	entries, err := b.parseManifest(ctx, bundlePath, manifestText)
	if err != nil {
		return nil, nil, err
	}

	return entries, members, nil
}

func (b *builder) parseManifest(
	ctx context.Context,
	bundlePath string,
	text string,
) ([]manifestEntry, error) {
	entries := []manifestEntry{}

	for line := range strings.SplitSeq(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) != manifestFieldNum {
			return nil, b.fail(
				ctx,
				"parse bundle manifest",
				errMalformedManifest,
				slog.String("path", bundlePath),
				slog.String("line", trimmed),
			)
		}

		entries = append(
			entries,
			manifestEntry{
				name:   fields[manifestNameIdx],
				sha256: fields[manifestSHA256Idx],
				member: fields[manifestPathIdx],
			},
		)
	}

	return entries, nil
}

func (b *builder) writeUnpacked(ctx context.Context, target string, content io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return b.fail(ctx, "create unpack dir", err, slog.String("path", target))
	}

	out, err := os.Create(target)
	if err != nil {
		return b.fail(ctx, "create unpacked file", err, slog.String("path", target))
	}

	if _, err := io.Copy(out, content); err != nil {
		_ = out.Close()

		return b.fail(ctx, "write unpacked file", err, slog.String("path", target))
	}

	if err := out.Close(); err != nil {
		return b.fail(ctx, "close unpacked file", err, slog.String("path", target))
	}

	b.log.DebugContext(ctx, "wanconfigstack: unpacked", "path", target)

	return nil
}
