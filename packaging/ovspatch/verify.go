package ovspatch

// Upstream verification checks that Dockerfiles
// match patches/manifest.json, downloads the pinned
// upstream archive, applies every patch strictly,
// and validates DOCA Debian metadata preparation.
//
// CI runs this check on every pull request so a
// Renovate DOCA version bump cannot pass when its
// archive digest drifts or a patch fails to apply.
//
// Example:
//
//	Running `ovspatch verify-upstream -manifest
//	patches/manifest.json -source doca-openvswitch
//	-dockerfile daemon/Dockerfile -dockerfile
//	packaging/Dockerfile.ovs-doca` downloads
//	openvswitch-source_3.6.1000-1_all.deb and fails
//	immediately if Patch 0001 does not apply cleanly.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

const (
	dockerfileArgPrefix     = "ARG "
	argOVSSourceURL         = "OVS_SOURCE_URL"
	argOVSSourceSHA256      = "OVS_SOURCE_SHA256"
	argDOCAAPTRepo          = "DOCA_APT_REPO"
	docaRepoPathSegment     = "/repo/doca/"
	upstreamDownloadTimeout = 5 * time.Minute
	upstreamTarRelPath      = "usr/src/openvswitch/openvswitch.tar.gz"
	tempVerifyDirPattern    = "ovspatch-verify-*"
	tempDebFilename         = "ovs-source.deb"
	tempUnpackSubdir        = "unpack"
	tempSourceSubdir        = "src"
	tempDirMode             = 0o750
	tempFileMode            = 0o600
)

var (
	errDockerfilePinMismatch = errors.New("dockerfile pin disagrees with patch manifest")
	errDownloadStatus        = errors.New("unexpected HTTP status downloading upstream archive")
)

// VerifyDockerfilePins confirms a Dockerfile pins
// the exact archive URL, SHA-256 digest, and DOCA
// release version recorded in patches/manifest.json.
//
// Callstack: ovspatch > cli > [verify]
//
// Called by:
//
//	VerifyUpstream (verify.go)
//	TestVerifyDockerfilePins (ovspatch_test.go)
//
// What it does:
//  1. Parses ARG directives in dockerfilePath for
//     OVS_SOURCE_URL, OVS_SOURCE_SHA256, and optional
//     DOCA_APT_REPO.
//  2. Fails loudly if either required ARG is absent
//     or disagrees with source, or if DOCA_APT_REPO
//     points at a different DOCA release.
//
// Example:
//
//	If Renovate updates daemon/Dockerfile to DOCA
//	3.6.2 without updating patches/manifest.json,
//	VerifyDockerfilePins fails with
//	errDockerfilePinMismatch.
func (p *Patcher) VerifyDockerfilePins(dockerfilePath string, source Source) error {
	cleanPath := filepath.Clean(dockerfilePath)

	data, err := p.fs.ReadFile(cleanPath)
	if err != nil {
		slog.Error("read Dockerfile failed", "path", cleanPath, "err", err)

		return fmt.Errorf("read Dockerfile %s: %w", cleanPath, err)
	}

	args := parseDockerfileArgs(bytes.NewReader(data))

	if got := args[argOVSSourceURL]; got != source.ArchiveURL {
		slog.Error(
			"Dockerfile OVS_SOURCE_URL mismatch",
			"path",
			cleanPath,
			"got",
			got,
			"want",
			source.ArchiveURL,
			"err",
			errDockerfilePinMismatch,
		)

		return fmt.Errorf(
			"%w in %s: %s got %q want %q",
			errDockerfilePinMismatch,
			cleanPath,
			argOVSSourceURL,
			got,
			source.ArchiveURL,
		)
	}

	if got := args[argOVSSourceSHA256]; !strings.EqualFold(got, source.ArchiveSHA256) {
		slog.Error(
			"Dockerfile OVS_SOURCE_SHA256 mismatch",
			"path",
			cleanPath,
			"got",
			got,
			"want",
			source.ArchiveSHA256,
			"err",
			errDockerfilePinMismatch,
		)

		return fmt.Errorf(
			"%w in %s: %s got %q want %q",
			errDockerfilePinMismatch,
			cleanPath,
			argOVSSourceSHA256,
			got,
			source.ArchiveSHA256,
		)
	}

	if repo, ok := args[argDOCAAPTRepo]; ok {
		wantSegment := docaRepoPathSegment + source.DOCAVersion + "/"
		if !strings.Contains(repo, wantSegment) {
			slog.Error(
				"Dockerfile DOCA_APT_REPO version mismatch",
				"path",
				cleanPath,
				"got",
				repo,
				"want_segment",
				wantSegment,
				"err",
				errDockerfilePinMismatch,
			)

			return fmt.Errorf(
				"%w in %s: %s %q missing %q",
				errDockerfilePinMismatch,
				cleanPath,
				argDOCAAPTRepo,
				repo,
				wantSegment,
			)
		}
	}

	return nil
}

// VerifyUpstream validates the manifest, checks
// every referenced Dockerfile, downloads the pinned
// upstream archive, verifies its SHA-256 and base
// tree, applies every patch, and prepares Debian
// packaging metadata inside a temporary workspace.
//
// Callstack: ovspatch > cli > [verify] > apply
//
// Called by:
//
//	runVerifyUpstream (apply.go)
//
// Calls:
//   - LoadManifest (manifest.go)
//   - VerifyManifestFiles (manifest.go)
//   - FindSource (manifest.go)
//   - VerifyDockerfilePins (verify.go)
//   - VerifyFileSHA256 (manifest.go)
//   - PrepareTree (apply.go)
//   - PrepareDOCADebianPackaging (debian.go)
//
// What it does:
//  1. Validates manifest schema and patch digests.
//  2. Confirms each Dockerfile matches the manifest.
//  3. Downloads archive_url to a temporary folder,
//     verifies archive_sha256, unpacks the tarball,
//     runs strict tree-hashed patch application, and
//     prepares Debian control and changelog files.
//  4. Deletes that temporary folder before exit.
//
// Example:
//
//	In GitHub Actions, a DOCA bump PR fails this
//	step whenever Patch 0001 fails to apply cleanly
//	or produces an unexpected git tree hash.
func (p *Patcher) VerifyUpstream(
	ctx context.Context,
	manifestPath string,
	sourceName string,
	dockerfiles []string,
) error {
	manifest, err := p.LoadManifest(manifestPath)
	if err != nil {
		return err
	}

	manifestDir := filepath.Dir(manifestPath)
	if err := p.VerifyManifestFiles(manifestDir, manifest); err != nil {
		return err
	}

	source, err := FindSource(manifest, sourceName)
	if err != nil {
		return err
	}

	for _, dockerfile := range dockerfiles {
		if err := p.VerifyDockerfilePins(dockerfile, source); err != nil {
			return err
		}
	}

	workDir, err := p.fs.MkdirTemp("", tempVerifyDirPattern)
	if err != nil {
		slog.Error("create temporary verify directory failed", "err", err)

		return fmt.Errorf("create temp verify dir: %w", err)
	}

	defer func() {
		_ = p.fs.RemoveAll(workDir)
	}()

	debPath := filepath.Join(workDir, tempDebFilename)
	if err := p.downloadArchive(ctx, source.ArchiveURL, debPath); err != nil {
		return err
	}

	if err := p.VerifyFileSHA256(debPath, source.ArchiveSHA256); err != nil {
		return fmt.Errorf("verify archive %s: %w", source.ArchiveURL, err)
	}

	srcDir, err := p.unpackUpstreamSource(ctx, workDir, debPath)
	if err != nil {
		return err
	}

	if err := p.PrepareTree(ctx, manifestDir, source, srcDir); err != nil {
		return err
	}

	return p.PrepareDOCADebianPackaging(srcDir, source)
}

func parseDockerfileArgs(reader io.Reader) map[string]string {
	parsed := make(map[string]string)
	scanner := bufio.NewScanner(reader)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, dockerfileArgPrefix) {
			continue
		}

		rest := strings.TrimSpace(strings.TrimPrefix(line, dockerfileArgPrefix))
		name, value, hasEq := strings.Cut(rest, "=")
		if !hasEq {
			continue
		}

		parsed[strings.TrimSpace(name)] = strings.Trim(strings.TrimSpace(value), `"'`)
	}

	return parsed
}

func (p *Patcher) downloadArchive(ctx context.Context, archiveURL string, destPath string) error {
	reqCtx, cancel := context.WithTimeout(ctx, upstreamDownloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, archiveURL, nil)
	if err != nil {
		slog.Error("build upstream archive request failed", "url", archiveURL, "err", err)

		return fmt.Errorf("build request for %s: %w", archiveURL, err)
	}

	client := &http.Client{
		Transport:     nil,
		CheckRedirect: nil,
		Jar:           nil,
		Timeout:       upstreamDownloadTimeout,
	}

	resp, err := client.Do(req)
	if err != nil {
		slog.Error("download upstream archive failed", "url", archiveURL, "err", err)

		return fmt.Errorf("download %s: %w", archiveURL, err)
	}

	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		slog.Error(
			"unexpected status downloading upstream archive",
			"url",
			archiveURL,
			"status",
			resp.StatusCode,
			"err",
			errDownloadStatus,
		)

		return fmt.Errorf("%w: %s returned %d", errDownloadStatus, archiveURL, resp.StatusCode)
	}

	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		slog.Error("read upstream archive failed", "url", archiveURL, "err", err)

		return fmt.Errorf("read %s: %w", archiveURL, err)
	}

	if err := p.fs.WriteFile(filepath.Clean(destPath), payload, tempFileMode); err != nil {
		slog.Error("write upstream archive failed", "path", destPath, "err", err)

		return fmt.Errorf("write %s: %w", destPath, err)
	}

	return nil
}

func (p *Patcher) unpackUpstreamSource(
	ctx context.Context,
	workDir string,
	debPath string,
) (string, error) {
	unpackDir := filepath.Join(workDir, tempUnpackSubdir)
	srcDir := filepath.Join(workDir, tempSourceSubdir)

	for _, dir := range []string{unpackDir, srcDir} {
		if err := p.fs.MkdirAll(dir, tempDirMode); err != nil {
			slog.Error("create unpack directory failed", "dir", dir, "err", err)

			return "", fmt.Errorf("create %s: %w", dir, err)
		}
	}

	if err := p.runCommand(ctx, workDir, "dpkg-deb", "-x", debPath, unpackDir); err != nil {
		return "", err
	}

	tarball := filepath.Join(unpackDir, upstreamTarRelPath)
	if err := p.runCommand(
		ctx,
		workDir,
		"tar",
		"-xzf",
		tarball,
		"-C",
		srcDir,
		"--strip-components=1",
	); err != nil {
		return "", err
	}

	return srcDir, nil
}

func (p *Patcher) runCommand(ctx context.Context, dir string, name string, args ...string) error {
	if _, err := p.runner.Run(ctx, dir, nil, name, args...); err != nil {
		slog.Error(
			"external command failed during upstream verification",
			"cmd",
			name,
			"args",
			args,
			"err",
			err,
		)

		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}

	return nil
}
