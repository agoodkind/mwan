// Package ovspatch pins upstream OVS-DOCA source
// archives and verifies each in-repo patch layer
// before Docker compiles libopenvswitch.a or builds
// BlueField-2 Debian packages.
//
// Each source entry pins an upstream .deb SHA-256,
// an unpacked git tree hash, ordered patch files
// with post-patch git tree hashes, and named
// fieldtest protections so future DOCA upgrades
// cannot drop a fix silently.
//
// Example:
//
//	When NVIDIA publishes a new DOCA release,
//	updating archive_url without refreshing
//	archive_sha256 and base_tree fails the build
//	before configure or dpkg-buildpackage runs.
package ovspatch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const supportedManifestVersion = 1

// PatchKind classifies whether a patch adds a
// mwan-specific feature, fixes a vendor defect, or
// backports commits from upstream Open vSwitch.
type PatchKind string

const (
	// PatchKindFeature marks a mwan-specific
	// capability added on top of OVS-DOCA.
	PatchKindFeature PatchKind = "feature"
	// PatchKindFix marks a mwan fix for a defect
	// in NVIDIA OVS-DOCA.
	PatchKindFix PatchKind = "fix"
	// PatchKindBackport marks a backport from
	// upstream Open vSwitch.
	PatchKindBackport PatchKind = "backport"
)

var (
	errManifestVersion   = errors.New("unsupported patch manifest version")
	errManifestInvalid   = errors.New("invalid patch manifest")
	errSourceNotFound    = errors.New("source not found in patch manifest")
	errPatchPathUnsafe   = errors.New("patch path escapes manifest directory")
	errChecksumMismatch  = errors.New("SHA-256 checksum mismatch")
	errTreeHashMismatch  = errors.New("git tree hash mismatch")
	errUnknownCommand    = errors.New("unknown ovspatch subcommand")
	errMissingFlagValue  = errors.New("missing required flag")
	errDebianControlEdit = errors.New("failed to prepare DOCA Debian packaging")
)

// Manifest is the root schema of
// patches/manifest.json. Version must equal 1.
type Manifest struct {
	Version     int          `json:"version"`
	Sources     []Source     `json:"sources"`
	Protections []Protection `json:"protections"`
}

// Source pins one upstream source archive and its
// ordered patch stack. ExpectedTree must match the
// final patch's ExpectedTree (or BaseTree when
// Patches is empty).
type Source struct {
	Name           string  `json:"name"`
	DOCAVersion    string  `json:"doca_version"`
	PackageVersion string  `json:"package_version"`
	PatchedVersion string  `json:"patched_version"`
	ArchiveURL     string  `json:"archive_url"`
	ArchiveSHA256  string  `json:"archive_sha256"`
	BaseTree       string  `json:"base_tree"`
	ExpectedTree   string  `json:"expected_tree"`
	Patches        []Patch `json:"patches"`
}

// Patch pins one unified diff relative to the
// manifest directory, its classification, optional
// upstream commit references, and the exact git
// tree hash produced after applying it.
type Patch struct {
	Path            string    `json:"path"`
	Kind            PatchKind `json:"kind"`
	Ticket          string    `json:"ticket"`
	UpstreamCommits []string  `json:"upstream_commits,omitempty"`
	SHA256          string    `json:"sha256"`
	ExpectedTree    string    `json:"expected_tree"`
}

// Protection records which hardware or integration
// test proves a patched defect stays fixed across
// future DOCA rebases.
type Protection struct {
	Feature   string   `json:"feature"`
	Source    string   `json:"source"`
	Ticket    string   `json:"ticket"`
	Selectors []string `json:"selectors"`
}

// LoadManifest parses patches/manifest.json and
// enforces structural invariants before any build
// or verification step touches source files.
//
// Callstack: ovspatch > [manifest] > apply
//
// Called by:
//
//	runVerifyManifest (apply.go)
//	runApply (apply.go)
//
// Calls:
//   - validateManifest (manifest.go)
//
// What it does:
//  1. Decodes the manifest JSON and rejects any
//     schema version other than 1.
//  2. Rejects duplicate source names, missing
//     digests or tickets, protections pointing to
//     unknown sources, and any source with a final
//     expected_tree disagreeing with its last patch.
//
// Example:
//
//	If an engineer adds Patch 0002 to manifest.json
//	and forgets to update source.expected_tree,
//	LoadManifest fails immediately in packaging CI.
func LoadManifest(manifestPath string) (Manifest, error) {
	cleanPath := filepath.Clean(manifestPath)

	data, err := os.ReadFile(cleanPath)
	if err != nil {
		slog.Error("read patch manifest failed", "path", cleanPath, "err", err)

		return Manifest{}, fmt.Errorf("read patch manifest %s: %w", cleanPath, err)
	}

	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		slog.Error("decode patch manifest failed", "path", cleanPath, "err", err)

		return Manifest{}, fmt.Errorf("decode patch manifest %s: %w", cleanPath, err)
	}

	if err := validateManifest(manifest); err != nil {
		return Manifest{}, err
	}

	return manifest, nil
}

// VerifyManifestFiles confirms every patch file
// referenced by the manifest is inside manifestDir
// and matches its pinned SHA-256 digest.
//
// Callstack: ovspatch > [manifest] > cli
//
// Called by:
//
//	runVerifyManifest (apply.go)
//	TestRepoManifestValid (ovspatch_test.go)
//
// Calls:
//   - resolvePatchPath (manifest.go)
//   - VerifyFileSHA256 (manifest.go)
//
// What it does:
//  1. Rejects absolute or parent-escaping paths so
//     a manifest cannot read files outside patches/.
//  2. Streams each patch through SHA-256 so an
//     unedited manifest catches accidental edits
//     to any .patch file during CI.
//
// Example:
//
//	Editing one hunk in 0001-conntrack-nat.patch
//	without updating manifest.json fails
//	`make -C packaging test` with a SHA-256 error.
func VerifyManifestFiles(manifestDir string, manifest Manifest) error {
	for _, source := range manifest.Sources {
		for _, patch := range source.Patches {
			fullPath, err := resolvePatchPath(manifestDir, patch.Path)
			if err != nil {
				return err
			}

			if err := VerifyFileSHA256(fullPath, patch.SHA256); err != nil {
				slog.Error(
					"patch file checksum verification failed",
					"path",
					patch.Path,
					"err",
					err,
				)

				return fmt.Errorf("verify patch %s: %w", patch.Path, err)
			}
		}
	}

	return nil
}

// FindSource looks up one pinned upstream package
// family in the manifest and fails loudly when the
// requested name is absent.
//
// Callstack: ovspatch > [manifest] > apply
//
// Called by:
//
//	runApply (apply.go)
//	TestRepoManifestValid (ovspatch_test.go)
//
// What it does:
//  1. Scans manifest.Sources for an exact name
//     match rather than falling back to the first
//     entry so a typo in a Dockerfile flag stops
//     the build.
//
// Example:
//
//	Passing `-source doca-ovs` instead of
//	`-source doca-openvswitch` fails with
//	errSourceNotFound.
func FindSource(manifest Manifest, sourceName string) (Source, error) {
	for _, source := range manifest.Sources {
		if source.Name == sourceName {
			return source, nil
		}
	}

	slog.Error("source missing from patch manifest", "source", sourceName, "err", errSourceNotFound)

	return Source{}, fmt.Errorf("%w: %s", errSourceNotFound, sourceName)
}

// VerifyFileSHA256 hashes a downloaded archive or
// patch file and fails when its digest differs
// from the manifest pin.
//
// Callstack: ovspatch > [manifest] > apply
//
// Called by:
//
//	VerifyManifestFiles (manifest.go)
//	PrepareTree (apply.go)
//	runApply (apply.go)
//
// What it does:
//  1. Streams the file through SHA-256 and runs a
//     case-insensitive hex comparison against
//     wantHex, reporting both hashes on mismatch.
//
// Example:
//
//	If NVIDIA replaces openvswitch-source.deb in
//	place, VerifyFileSHA256 stops the Docker build
//	before tar extraction runs.
func VerifyFileSHA256(filePath string, wantHex string) error {
	cleanPath := filepath.Clean(filePath)

	file, err := os.Open(cleanPath)
	if err != nil {
		slog.Error("open file for SHA-256 check failed", "path", cleanPath, "err", err)

		return fmt.Errorf("open %s: %w", cleanPath, err)
	}

	defer func() {
		_ = file.Close()
	}()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		slog.Error("hash file failed", "path", cleanPath, "err", err)

		return fmt.Errorf("hash %s: %w", cleanPath, err)
	}

	gotHex := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(gotHex, wantHex) {
		slog.Error(
			"SHA-256 checksum mismatch",
			"path",
			cleanPath,
			"got",
			gotHex,
			"want",
			wantHex,
			"err",
			errChecksumMismatch,
		)

		return fmt.Errorf(
			"%w for %s: got %s want %s",
			errChecksumMismatch,
			cleanPath,
			gotHex,
			wantHex,
		)
	}

	return nil
}

func validateManifest(manifest Manifest) error {
	if manifest.Version != supportedManifestVersion {
		slog.Error(
			"unsupported patch manifest version",
			"version",
			manifest.Version,
			"err",
			errManifestVersion,
		)

		return fmt.Errorf("%w: %d", errManifestVersion, manifest.Version)
	}

	if len(manifest.Sources) == 0 {
		slog.Error("patch manifest lists no sources", "err", errManifestInvalid)

		return fmt.Errorf("%w: sources list is empty", errManifestInvalid)
	}

	sourceNames := make(map[string]bool, len(manifest.Sources))
	for _, source := range manifest.Sources {
		if err := validateSource(source); err != nil {
			return err
		}

		if sourceNames[source.Name] {
			slog.Error(
				"duplicate source in manifest",
				"source",
				source.Name,
				"err",
				errManifestInvalid,
			)

			return fmt.Errorf("%w: duplicate source %q", errManifestInvalid, source.Name)
		}

		sourceNames[source.Name] = true
	}

	for _, protection := range manifest.Protections {
		if protection.Feature == "" || len(protection.Selectors) == 0 ||
			!sourceNames[protection.Source] {
			slog.Error(
				"invalid protection entry in manifest",
				"feature",
				protection.Feature,
				"source",
				protection.Source,
				"err",
				errManifestInvalid,
			)

			return fmt.Errorf("%w: invalid protection %q", errManifestInvalid, protection.Feature)
		}
	}

	return nil
}

func validateSource(source Source) error {
	if source.Name == "" || source.ArchiveURL == "" || source.ArchiveSHA256 == "" ||
		source.BaseTree == "" || source.ExpectedTree == "" || source.PatchedVersion == "" {
		slog.Error(
			"source entry missing required fields",
			"source",
			source.Name,
			"err",
			errManifestInvalid,
		)

		return fmt.Errorf("%w: source %q missing required fields", errManifestInvalid, source.Name)
	}

	lastTree := source.BaseTree
	for _, patch := range source.Patches {
		if patch.Path == "" || patch.Ticket == "" || patch.SHA256 == "" ||
			patch.ExpectedTree == "" {
			slog.Error(
				"patch entry missing required fields",
				"path",
				patch.Path,
				"err",
				errManifestInvalid,
			)

			return fmt.Errorf(
				"%w: patch %q missing required fields",
				errManifestInvalid,
				patch.Path,
			)
		}

		if err := validatePatchKind(patch); err != nil {
			return err
		}

		lastTree = patch.ExpectedTree
	}

	if lastTree != source.ExpectedTree {
		slog.Error(
			"source expected_tree disagrees with final patch expected_tree",
			"source",
			source.Name,
			"source_expected_tree",
			source.ExpectedTree,
			"last_patch_expected_tree",
			lastTree,
			"err",
			errManifestInvalid,
		)

		return fmt.Errorf(
			"%w: source %q expected_tree %s != final patch %s",
			errManifestInvalid,
			source.Name,
			source.ExpectedTree,
			lastTree,
		)
	}

	return nil
}

func validatePatchKind(patch Patch) error {
	switch patch.Kind {
	case PatchKindFeature, PatchKindFix:
		if len(patch.UpstreamCommits) > 0 {
			slog.Error(
				"non-backport patch lists upstream commits",
				"path",
				patch.Path,
				"kind",
				patch.Kind,
				"err",
				errManifestInvalid,
			)

			return fmt.Errorf(
				"%w: patch %q with kind %q must not set upstream_commits",
				errManifestInvalid,
				patch.Path,
				patch.Kind,
			)
		}

		return nil
	case PatchKindBackport:
		return nil
	default:
		slog.Error(
			"invalid patch kind in manifest",
			"path",
			patch.Path,
			"kind",
			patch.Kind,
			"err",
			errManifestInvalid,
		)

		return fmt.Errorf(
			"%w: patch %q has invalid kind %q (want feature, fix, or backport)",
			errManifestInvalid,
			patch.Path,
			patch.Kind,
		)
	}
}

func resolvePatchPath(manifestDir string, relPath string) (string, error) {
	if filepath.IsAbs(relPath) {
		slog.Error("patch path must be relative", "path", relPath, "err", errPatchPathUnsafe)

		return "", fmt.Errorf("%w: %s", errPatchPathUnsafe, relPath)
	}

	baseDir, err := filepath.Abs(manifestDir)
	if err != nil {
		slog.Error("resolve manifest directory failed", "dir", manifestDir, "err", err)

		return "", fmt.Errorf("resolve manifest dir %s: %w", manifestDir, err)
	}

	target := filepath.Clean(filepath.Join(baseDir, relPath))
	prefix := baseDir + string(filepath.Separator)
	if !strings.HasPrefix(target, prefix) {
		slog.Error(
			"patch path escapes manifest directory",
			"path",
			relPath,
			"err",
			errPatchPathUnsafe,
		)

		return "", fmt.Errorf("%w: %s", errPatchPathUnsafe, relPath)
	}

	return target, nil
}
