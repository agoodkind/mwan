package ovspatch

// Patch application and CLI entrypoints verify
// upstream OVS-DOCA trees with exact git tree
// hashes before and after every patch layer.
//
// Checking git write-tree instead of relying on
// `git apply` alone catches drifted upstream
// tarballs, stray files, and fuzzy hunk shifts
// before Docker compiles C code or builds .debs.
//
// Example:
//
//	During `packaging/Dockerfile.ovs-doca`,
//	`ovspatch apply` checks the unpacked 3.6.1000-1
//	base tree, applies Patch 0001, confirms the
//	resulting tree hash matches manifest.json, and
//	rewrites debian/control for doca-openvswitch.

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
)

const (
	envGitNoSystem    = "GIT_CONFIG_NOSYSTEM=1"
	envGitGlobalEmpty = "GIT_CONFIG_GLOBAL=/dev/null"
)

// PrepareTree verifies the unpacked upstream
// source directory and applies each pinned patch
// with strict per-layer git tree-hash checks.
//
// Callstack: ovspatch > cli > [apply] > git
//
// Called by:
//
//	runApply (apply.go)
//	TestPrepareTreeAndTamperDetection (ovspatch_test.go)
//
// Calls:
//   - snapshotTree (apply.go)
//   - resolvePatchPath (manifest.go)
//   - VerifyFileSHA256 (manifest.go)
//   - runGit (apply.go)
//
// What it does:
//  1. Initializes a throwaway git repository inside
//     sourceDir with global and system git config
//     disabled so host settings like core.autocrlf
//     cannot alter tree hashes.
//  2. Confirms the unpacked base tree equals
//     source.BaseTree before applying any diff.
//  3. For each patch in order, checks its SHA-256,
//     runs `git apply --check` and `git apply`,
//     and confirms the post-patch tree hash.
//  4. Deletes the temporary .git directory so
//     dpkg-buildpackage does not pack git metadata.
//
// Example:
//
//	If an upstream rebuild changes one unrelated C
//	header, step 2 aborts with errTreeHashMismatch
//	before Patch 0001 runs.
func (p *Patcher) PrepareTree(
	ctx context.Context,
	manifestDir string,
	source Source,
	sourceDir string,
) error {
	cleanDir := filepath.Clean(sourceDir)

	if err := p.runGit(ctx, cleanDir, "init", "-q"); err != nil {
		return fmt.Errorf("init temporary git repository: %w", err)
	}

	baseTree, err := p.snapshotTree(ctx, cleanDir)
	if err != nil {
		return err
	}

	if baseTree != source.BaseTree {
		slog.Error(
			"extracted source base_tree mismatch",
			"got",
			baseTree,
			"want",
			source.BaseTree,
			"err",
			errTreeHashMismatch,
		)

		return fmt.Errorf(
			"%w: base_tree got %s want %s",
			errTreeHashMismatch,
			baseTree,
			source.BaseTree,
		)
	}

	for _, patch := range source.Patches {
		patchFile, err := resolvePatchPath(manifestDir, patch.Path)
		if err != nil {
			return err
		}

		if err := p.VerifyFileSHA256(patchFile, patch.SHA256); err != nil {
			return fmt.Errorf("verify patch %s: %w", patch.Path, err)
		}

		if err := p.runGit(ctx, cleanDir, "apply", "--check", patchFile); err != nil {
			return fmt.Errorf("check patch %s: %w", patch.Path, err)
		}

		if err := p.runGit(ctx, cleanDir, "apply", patchFile); err != nil {
			return fmt.Errorf("apply patch %s: %w", patch.Path, err)
		}

		gotTree, err := p.snapshotTree(ctx, cleanDir)
		if err != nil {
			return err
		}

		if gotTree != patch.ExpectedTree {
			slog.Error(
				"post-patch tree hash mismatch",
				"patch",
				patch.Path,
				"got",
				gotTree,
				"want",
				patch.ExpectedTree,
				"err",
				errTreeHashMismatch,
			)

			return fmt.Errorf(
				"%w after %s: got %s want %s",
				errTreeHashMismatch,
				patch.Path,
				gotTree,
				patch.ExpectedTree,
			)
		}
	}

	if err := p.fs.RemoveAll(filepath.Join(cleanDir, ".git")); err != nil {
		slog.Error("remove temporary git metadata failed", "dir", cleanDir, "err", err)

		return fmt.Errorf("remove temporary .git metadata: %w", err)
	}

	slog.Info(
		"verified and applied OVS-DOCA patch series",
		"source",
		source.Name,
		"patches",
		len(source.Patches),
		"tree",
		source.ExpectedTree,
	)

	return nil
}

type cliSubcommand string

const (
	subcommandVerifyManifest cliSubcommand = "verify-manifest"
	subcommandVerifyUpstream cliSubcommand = "verify-upstream"
	subcommandApply          cliSubcommand = "apply"
)

// MainWithDeps builds a Patcher from deps and
// runs Main, returning exit code 1 if setup or
// execution fails.
//
// Callstack: main > [cli] > apply
//
// Called by:
//
//	main (cmd/ovspatch/main.go)
//
// Calls:
//   - New (ports.go)
//   - Patcher.Main (apply.go)
//
// What it does:
//  1. Constructs a Patcher from deps.
//  2. Logs initialization failure and returns 1
//     when a required dependency is nil.
//  3. Delegates argv execution to Patcher.Main.
//
// Example:
//
//	cmd/ovspatch passes os.Args and OS adapters
//	and exits with the returned code.
func MainWithDeps(args []string, runner CommandRunner, filesystem Filesystem) int {
	patcher, err := New(Dependencies{
		Runner: runner,
		FS:     filesystem,
	})
	if err != nil {
		slog.Error("initialize ovspatch failed", "err", err)

		return 1
	}

	return patcher.Main(args)
}

// Main maps CLI verification or patch errors into
// a process exit code for Docker build stages.
//
// Callstack: main > [cli] > apply
//
// Called by:
//
//	main (cmd/ovspatch/main.go)
//
// Calls:
//   - RunCLI (apply.go)
//
// What it does:
//  1. Drops argv[0], runs the subcommand, logs any
//     error through slog, and returns 1 on failure
//     so Docker aborts the failing build layer.
//
// Example:
//
//	A tampered patch exits 1 and stops the
//	daemon/Dockerfile ovs-parser stage.
func (p *Patcher) Main(args []string) int {
	var subArgs []string
	if len(args) > 1 {
		subArgs = args[1:]
	}

	if err := p.RunCLI(context.Background(), subArgs); err != nil {
		slog.Error("ovspatch command failed", "err", err)

		return 1
	}

	return 0
}

// RunCLI dispatches `verify-manifest` (offline CI
// check) and `apply` (Docker build step).
//
// Callstack: main > Main > [cli]
//
// Called by:
//
//	Main (apply.go)
//
// Calls:
//   - runVerifyManifest (apply.go)
//   - runApply (apply.go)
//
// What it does:
//  1. Rejects missing or unknown subcommands with
//     errUnknownCommand instead of defaulting.
//  2. Routes `verify-manifest` to checksum checks
//     and `apply` to archive, tree, patch, and
//     optional Debian packaging preparation.
//
// Example:
//
//	`ovspatch apply -manifest patches/manifest.json
//	-source doca-openvswitch -dir /usr/src/ovs
//	-archive /tmp/ovs-source.deb` prepares the
//	patched tree for libopenvswitch.a compilation.
func (p *Patcher) RunCLI(ctx context.Context, args []string) error {
	if len(args) == 0 {
		slog.Error("ovspatch requires a subcommand", "err", errUnknownCommand)

		return fmt.Errorf("%w: expected verify-manifest or apply", errUnknownCommand)
	}

	switch cliSubcommand(args[0]) {
	case subcommandVerifyManifest:
		return p.runVerifyManifest(args[1:])
	case subcommandVerifyUpstream:
		return p.runVerifyUpstream(ctx, args[1:])
	case subcommandApply:
		return p.runApply(ctx, args[1:])
	default:
		slog.Error("unknown ovspatch subcommand", "subcommand", args[0], "err", errUnknownCommand)

		return fmt.Errorf("%w: %s", errUnknownCommand, args[0])
	}
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(value string) error {
	*s = append(*s, value)

	return nil
}

func (p *Patcher) runVerifyUpstream(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("verify-upstream", flag.ContinueOnError)
	manifestPath := flags.String(
		"manifest",
		"patches/manifest.json",
		"Path to patches/manifest.json",
	)
	sourceName := flags.String("source", "doca-openvswitch", "Source name in manifest")

	var dockerfiles stringSliceFlag
	flags.Var(
		&dockerfiles,
		"dockerfile",
		"Dockerfile path with OVS/DOCA ARGs to verify against manifest",
	)

	if err := flags.Parse(args); err != nil {
		slog.Error("parse verify-upstream flags failed", "err", err)

		return fmt.Errorf("parse verify-upstream flags: %w", err)
	}

	return p.VerifyUpstream(ctx, *manifestPath, *sourceName, dockerfiles)
}

func (p *Patcher) runVerifyManifest(args []string) error {
	flags := flag.NewFlagSet("verify-manifest", flag.ContinueOnError)
	manifestPath := flags.String(
		"manifest",
		"patches/manifest.json",
		"Path to patches/manifest.json",
	)

	if err := flags.Parse(args); err != nil {
		slog.Error("parse verify-manifest flags failed", "err", err)

		return fmt.Errorf("parse verify-manifest flags: %w", err)
	}

	manifest, err := p.LoadManifest(*manifestPath)
	if err != nil {
		return err
	}

	return p.VerifyManifestFiles(filepath.Dir(*manifestPath), manifest)
}

func (p *Patcher) runApply(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	manifestPath := flags.String(
		"manifest",
		"patches/manifest.json",
		"Path to patches/manifest.json",
	)
	sourceName := flags.String("source", "doca-openvswitch", "Source name in manifest")
	sourceDir := flags.String("dir", "", "Extracted upstream source directory")
	archivePath := flags.String("archive", "", "Optional upstream archive path to verify SHA-256")
	prepareDebian := flags.Bool(
		"prepare-debian",
		false,
		"Prepare DOCA Debian control and changelog",
	)

	if err := flags.Parse(args); err != nil {
		slog.Error("parse apply flags failed", "err", err)

		return fmt.Errorf("parse apply flags: %w", err)
	}

	if *sourceDir == "" {
		slog.Error("apply requires -dir", "err", errMissingFlagValue)

		return fmt.Errorf("%w: -dir", errMissingFlagValue)
	}

	manifest, err := p.LoadManifest(*manifestPath)
	if err != nil {
		return err
	}

	source, err := FindSource(manifest, *sourceName)
	if err != nil {
		return err
	}

	if *archivePath != "" {
		if err := p.VerifyFileSHA256(*archivePath, source.ArchiveSHA256); err != nil {
			return fmt.Errorf("verify archive %s: %w", *archivePath, err)
		}
	}

	if err := p.PrepareTree(ctx, filepath.Dir(*manifestPath), source, *sourceDir); err != nil {
		return err
	}

	if *prepareDebian {
		return p.PrepareDOCADebianPackaging(*sourceDir, source)
	}

	return nil
}

func (p *Patcher) snapshotTree(ctx context.Context, dir string) (string, error) {
	if err := p.runGit(ctx, dir, "add", "-A"); err != nil {
		slog.Error("stage source tree failed", "dir", dir, "err", err)

		return "", fmt.Errorf("stage source tree: %w", err)
	}

	out, err := p.runGitOutput(ctx, dir, "write-tree")
	if err != nil {
		slog.Error("compute git tree hash failed", "dir", dir, "err", err)

		return "", fmt.Errorf("compute git tree hash: %w", err)
	}

	return strings.TrimSpace(out), nil
}

func (p *Patcher) runGit(ctx context.Context, dir string, args ...string) error {
	_, err := p.runGitOutput(ctx, dir, args...)

	return err
}

func (p *Patcher) runGitOutput(ctx context.Context, dir string, args ...string) (string, error) {
	env := []string{
		envGitNoSystem,
		envGitGlobalEmpty,
	}
	out, err := p.runner.Run(ctx, dir, env, "git", args...)
	if err != nil {
		slog.Error("git command failed during patch verification", "args", args, "err", err)

		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}

	return string(out), nil
}
