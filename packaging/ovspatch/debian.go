package ovspatch

// Debian packaging preparation restores NVIDIA's
// doca-openvswitch binary package metadata inside
// the unpacked openvswitch-source archive.
//
// NVIDIA publishes only the non-DOCA source .deb,
// where debian/rules stripped the doca- prefix
// from debian/control even though
// debian/doca-openvswitch-*.install still expects
// doca-openvswitch-* stanzas.
//
// Example:
//
//	Preparing 3.6.1000-1 with patched_version
//	3.6.1000-1+mwan1 lets dpkg-buildpackage emit
//	doca-openvswitch-switch_3.6.1000-1+mwan1.deb
//	that upgrades BlueField-2 cleanly via apt.

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
)

const debianFileMode = 0o600

// PrepareDOCADebianPackaging rewrites Debian
// control and changelog files so dpkg-buildpackage
// builds drop-in doca-openvswitch packages.
//
// Callstack: ovspatch > apply > [debian]
//
// Called by:
//
//	runApply (apply.go)
//	TestPrepareDOCADebianPackaging (ovspatch_test.go)
//
// Calls:
//   - rewriteDOCAControl (debian.go)
//   - prependPatchedChangelog (debian.go)
//
// What it does:
//  1. Renames Package stanzas and version-locked
//     Depends lines (${binary:Version} and
//     ${source:Version}) to doca-openvswitch-*
//     while keeping Provides, Breaks, Replaces,
//     and Conflicts on openvswitch-* so the built
//     packages replace stock openvswitch instead
//     of conflicting with themselves.
//  2. Prepends source.PatchedVersion to
//     debian/changelog so +mwan1 sorts above
//     NVIDIA's 3.6.1000-1 in dpkg and below any
//     future 3.6.1001-1 release.
//
// Example:
//
//	On BlueField-2 running 3.6.0038-1, apt upgrades
//	all five doca-openvswitch packages to
//	3.6.1000-1+mwan1 with zero removals.
func PrepareDOCADebianPackaging(sourceDir string, source Source) error {
	root, err := os.OpenRoot(sourceDir)
	if err != nil {
		slog.Error("open source directory root failed", "dir", sourceDir, "err", err)

		return fmt.Errorf("open source root %s: %w", sourceDir, err)
	}

	defer func() {
		_ = root.Close()
	}()

	if err := rewriteDOCAControl(root); err != nil {
		return err
	}

	return prependPatchedChangelog(root, source)
}

func rewriteDOCAControl(root *os.Root) error {
	raw, err := root.ReadFile("debian/control")
	if err != nil {
		slog.Error("read debian/control failed", "err", err)

		return fmt.Errorf("read debian/control: %w", err)
	}

	lines := strings.Split(string(raw), "\n")
	inDepends := false
	renamedPackages := 0

	for idx, line := range lines {
		switch {
		case strings.HasPrefix(line, "Package: openvswitch-"):
			lines[idx] = strings.Replace(
				line,
				"Package: openvswitch-",
				"Package: doca-openvswitch-",
				1,
			)
			renamedPackages++
			inDepends = false
		case line == "Package: python3-openvswitch":
			lines[idx] = "Package: python3-doca-openvswitch"
			renamedPackages++
			inDepends = false
		case strings.HasPrefix(line, "Depends:"):
			inDepends = true
			lines[idx] = rewriteDependsLine(line)
		case inDepends && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")):
			lines[idx] = rewriteDependsLine(line)
		default:
			inDepends = false
		}
	}

	if renamedPackages == 0 {
		slog.Error(
			"debian/control contained no openvswitch packages to rename",
			"err",
			errDebianControlEdit,
		)

		return fmt.Errorf("%w: no openvswitch-* Package stanzas found", errDebianControlEdit)
	}

	updated := strings.Join(lines, "\n")
	if err := root.WriteFile("debian/control", []byte(updated), debianFileMode); err != nil {
		slog.Error("write debian/control failed", "err", err)

		return fmt.Errorf("write debian/control: %w", err)
	}

	return nil
}

func rewriteDependsLine(line string) string {
	if !strings.Contains(line, "${binary:Version}") &&
		!strings.Contains(line, "${source:Version}") {
		return line
	}

	out := strings.ReplaceAll(line, "python3-openvswitch ", "python3-doca-openvswitch ")
	out = strings.ReplaceAll(out, "openvswitch-", "doca-openvswitch-")
	out = strings.ReplaceAll(out, "doca-doca-openvswitch-", "doca-openvswitch-")

	return out
}

func prependPatchedChangelog(root *os.Root, source Source) error {
	raw, err := root.ReadFile("debian/changelog")
	if err != nil {
		slog.Error("read debian/changelog failed", "err", err)

		return fmt.Errorf("read debian/changelog: %w", err)
	}

	tickets := make([]string, 0, len(source.Patches))
	for _, patch := range source.Patches {
		tickets = append(tickets, patch.Ticket)
	}

	entry := fmt.Sprintf(
		"openvswitch (%s) stable; urgency=medium\n\n"+
			"  * Apply in-repo mwan OVS-DOCA patches (%s)\n\n"+
			" -- mwan packaging <alex@goodkind.io>  Tue, 30 Dec 2026 00:00:00 +0000\n\n",
		source.PatchedVersion,
		strings.Join(tickets, ", "),
	)

	if err := root.WriteFile(
		"debian/changelog",
		append([]byte(entry), raw...),
		debianFileMode,
	); err != nil {
		slog.Error("write debian/changelog failed", "err", err)

		return fmt.Errorf("write debian/changelog: %w", err)
	}

	return nil
}
