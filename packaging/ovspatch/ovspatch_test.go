package ovspatch_test

// Unit tests for ovspatch verify the repository's
// real patches/manifest.json on every CI run,
// confirm PrepareTree rejects drifted base trees,
// and confirm DOCA Debian control rewriting keeps
// Provides and Conflicts stanzas intact.
//
// Example:
//
//	Editing Patch 0001 without updating its SHA-256
//	in patches/manifest.json fails
//	TestRepoManifestValid in packaging CI.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	execrunner "goodkind.io/mwan/packaging/internal/exec"
	osfs "goodkind.io/mwan/packaging/internal/fs"
	"goodkind.io/mwan/packaging/ovspatch"
)

func newRealPatcher(t *testing.T) *ovspatch.Patcher {
	t.Helper()

	patcher, err := ovspatch.New(ovspatch.Dependencies{
		Runner: execrunner.NewRunner(),
		FS:     osfs.New(),
	})
	if err != nil {
		t.Fatalf("ovspatch.New failed: %v", err)
	}

	return patcher
}

const (
	testEnvPathName       = "PATH"
	testEnvPathPrefix     = "PATH="
	testEnvGitNoSystem    = "GIT_CONFIG_NOSYSTEM=1"
	testEnvGitGlobalEmpty = "GIT_CONFIG_GLOBAL=/dev/null"
)

func TestRepoManifestValid(t *testing.T) {
	t.Parallel()

	patcher := newRealPatcher(t)
	manifestPath := filepath.Join("..", "..", "patches", "manifest.json")
	manifest, err := patcher.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest(%s) = %v, want nil", manifestPath, err)
	}

	if err := patcher.VerifyManifestFiles(filepath.Dir(manifestPath), manifest); err != nil {
		t.Fatalf("VerifyManifestFiles = %v, want nil", err)
	}

	source, err := ovspatch.FindSource(manifest, "doca-openvswitch")
	if err != nil {
		t.Fatalf("FindSource = %v, want nil", err)
	}

	if source.PackageVersion == "" || source.PatchedVersion == source.PackageVersion {
		t.Fatalf("invalid versions %q and %q", source.PackageVersion, source.PatchedVersion)
	}

	for _, patch := range source.Patches {
		switch patch.Kind {
		case ovspatch.PatchKindFeature, ovspatch.PatchKindFix, ovspatch.PatchKindBackport:
		default:
			t.Fatalf("patch %s has unexpected kind %q", patch.Path, patch.Kind)
		}
	}
}

func TestLoadManifestRejectsInvalidPatchKind(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		patch   string
		wantErr bool
	}{
		{
			name:    "valid backport with upstream commits",
			patch:   `{"path":"p.patch","kind":"backport","ticket":"MWAN-898","upstream_commits":["abc123"],"sha256":"a","expected_tree":"t"}`,
			wantErr: false,
		},
		{
			name:    "missing kind",
			patch:   `{"path":"p.patch","ticket":"MWAN-898","sha256":"a","expected_tree":"t"}`,
			wantErr: true,
		},
		{
			name:    "unknown kind",
			patch:   `{"path":"p.patch","kind":"other","ticket":"MWAN-898","sha256":"a","expected_tree":"t"}`,
			wantErr: true,
		},
		{
			name:    "non-backport with upstream commits",
			patch:   `{"path":"p.patch","kind":"fix","ticket":"MWAN-898","upstream_commits":["abc123"],"sha256":"a","expected_tree":"t"}`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				manifestPath := filepath.Join(t.TempDir(), "manifest.json")
				body := `{"version":1,"sources":[{"name":"demo","doca_version":"3.6.1","package_version":"1.0-1","patched_version":"1.0-1+mwan1","archive_url":"https://example.invalid/a.deb","archive_sha256":"a","base_tree":"b","expected_tree":"t","patches":[` + tc.patch + `]}],"protections":[]}`
				if err := os.WriteFile(manifestPath, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}

				patcher := newRealPatcher(t)
				_, err := patcher.LoadManifest(manifestPath)
				if tc.wantErr && err == nil {
					t.Fatalf("LoadManifest = nil, want error for %s", tc.name)
				}

				if !tc.wantErr && err != nil {
					t.Fatalf("LoadManifest = %v, want nil for %s", err, tc.name)
				}
			},
		)
	}
}

func TestPrepareTreeAndTamperDetection(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	targetFile := filepath.Join(srcDir, "hello.txt")
	if err := os.WriteFile(targetFile, []byte("line1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseTree := computeGitTree(t, srcDir)

	patchText := strings.Join(
		[]string{
			"diff --git a/hello.txt b/hello.txt",
			"--- a/hello.txt",
			"+++ b/hello.txt",
			"@@ -1 +1,2 @@",
			" line1",
			"+line2",
			"",
		},
		"\n",
	)
	patchDir := filepath.Join(tmpDir, "patches")
	if err := os.MkdirAll(filepath.Join(patchDir, "demo"), 0o755); err != nil {
		t.Fatal(err)
	}

	patchFile := filepath.Join(patchDir, "demo", "0001-add-line.patch")
	if err := os.WriteFile(patchFile, []byte(patchText), 0o644); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte(patchText))
	patchSHA := hex.EncodeToString(sum[:])

	expectedDir := filepath.Join(tmpDir, "expected")
	if err := os.MkdirAll(expectedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(expectedDir, "hello.txt"),
		[]byte("line1\nline2\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	expectedTree := computeGitTree(t, expectedDir)

	source := ovspatch.Source{
		Name:           "demo",
		DOCAVersion:    "3.6.1",
		PackageVersion: "1.0-1",
		PatchedVersion: "1.0-1+mwan1",
		ArchiveURL:     "https://example.invalid/demo.deb",
		ArchiveSHA256:  patchSHA,
		BaseTree:       baseTree,
		ExpectedTree:   expectedTree,
		Patches: []ovspatch.Patch{
			{
				Path:         "demo/0001-add-line.patch",
				Ticket:       "MWAN-886",
				SHA256:       patchSHA,
				ExpectedTree: expectedTree,
			},
		},
	}

	patcher := newRealPatcher(t)
	if err := patcher.PrepareTree(t.Context(), patchDir, source, srcDir); err != nil {
		t.Fatalf("PrepareTree(valid) = %v, want nil", err)
	}

	gotBytes, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatal(err)
	}

	if string(gotBytes) != "line1\nline2\n" {
		t.Fatalf("patched content = %q, want %q", string(gotBytes), "line1\nline2\n")
	}

	badSource := source
	badSource.BaseTree = "0000000000000000000000000000000000000000"
	if err := patcher.PrepareTree(t.Context(), patchDir, badSource, srcDir); err == nil {
		t.Fatal("PrepareTree(bad base_tree) = nil, want error")
	}
}

func TestPrepareDOCADebianPackaging(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	debianDir := filepath.Join(tmpDir, "debian")
	if err := os.MkdirAll(debianDir, 0o755); err != nil {
		t.Fatal(err)
	}

	libDir := filepath.Join(tmpDir, "lib")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatal(err)
	}

	control := strings.Join(
		[]string{
			"Source: openvswitch",
			"",
			"Package: openvswitch-switch",
			"Depends:",
			" openvswitch-common (= ${binary:Version}),",
			" python3-openvswitch (>= ${source:Version}),",
			"Provides:",
			" openvswitch-switch (= 3.3),",
			"Conflicts:",
			" openvswitch-switch,",
			"",
			"Package: python3-openvswitch",
			"",
		},
		"\n",
	)
	if err := os.WriteFile(
		filepath.Join(debianDir, "control"),
		[]byte(control),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	changelog := "openvswitch (3.6.1000-1) stable; urgency=medium\n\n  * base\n"
	if err := os.WriteFile(
		filepath.Join(debianDir, "changelog"),
		[]byte(changelog),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	utilSource := strings.Join(
		[]string{
			"    if (!strcmp(version, VERSION)) {",
			"        program_version = xasprintf(\"%s (Open vSwitch) \"",
			"                                    OVS_DOCA_VERSION_STRING\"\\n\",",
			"                                    program_name);",
			"    } else {",
			"        program_version = xasprintf(\"%s %s\\n\"",
			"                                    \"Open vSwitch Library \"",
			"                                    OVS_DOCA_VERSION_STRING\"\\n\",",
			"                                    program_name, version);",
			"    }",
			"",
		},
		"\n",
	)
	if err := os.WriteFile(filepath.Join(libDir, "util.c"), []byte(utilSource), 0o644); err != nil {
		t.Fatal(err)
	}

	source := ovspatch.Source{
		Name:           "doca-openvswitch",
		DOCAVersion:    "3.6.1",
		PackageVersion: "3.6.1000-1",
		PatchedVersion: "3.6.1000-1+mwan1",
		ArchiveURL:     "https://example.invalid/ovs.deb",
		ArchiveSHA256:  "abc",
		BaseTree:       "abc",
		ExpectedTree:   "def",
		Patches: []ovspatch.Patch{
			{Path: "p.patch", Ticket: "MWAN-886", SHA256: "abc", ExpectedTree: "def"},
		},
	}

	patcher := newRealPatcher(t)
	if err := patcher.PrepareDOCADebianPackaging(tmpDir, source); err != nil {
		t.Fatalf("PrepareDOCADebianPackaging = %v, want nil", err)
	}

	gotControl, err := os.ReadFile(filepath.Join(debianDir, "control"))
	if err != nil {
		t.Fatal(err)
	}

	text := string(gotControl)

	for _, want := range []string{
		"Source: openvswitch",
		"Package: doca-openvswitch-switch",
		" doca-openvswitch-common (= ${binary:Version}),",
		" python3-doca-openvswitch (>= ${source:Version}),",
		"Package: python3-doca-openvswitch",
		"Provides:\n openvswitch-switch (= 3.3),",
		"Conflicts:\n openvswitch-switch,",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rewritten control missing %q:\n%s", want, text)
		}
	}

	gotChangelog, err := os.ReadFile(filepath.Join(debianDir, "changelog"))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(string(gotChangelog), "openvswitch (3.6.1000-1+mwan1)") {
		t.Fatalf("changelog = %q, want patched version header", string(gotChangelog))
	}

	gotUtil, err := os.ReadFile(filepath.Join(libDir, "util.c"))
	if err != nil {
		t.Fatal(err)
	}

	wantLine := "OVS_DOCA_VERSION_STRING\" (goodkind.io/mwan patch 3.6.1000-1+mwan1)\\n\","
	if strings.Count(string(gotUtil), wantLine) != 2 {
		t.Fatalf("lib/util.c missing stamped version lines:\n%s", string(gotUtil))
	}

	if err := patcher.PrepareDOCADebianPackaging(tmpDir, source); err == nil {
		t.Fatal("second PrepareDOCADebianPackaging = nil, want error on already-stamped lib/util.c")
	}
}

func TestVerifyDockerfilePins(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	source := ovspatch.Source{
		Name:           "doca-openvswitch",
		DOCAVersion:    "3.6.1",
		PackageVersion: "3.6.1000-1",
		PatchedVersion: "3.6.1000-1+mwan1",
		ArchiveURL:     "https://linux.mellanox.com/public/repo/doca/3.6.1/ubuntu22.04/x86_64/pool/openvswitch-source_3.6.1000-1_all.deb",
		ArchiveSHA256:  "fb0c09492ecae0f3d9a2de56d2608d2564967c608293aa7c7923a153bf91d1fd",
		BaseTree:       "abc",
		ExpectedTree:   "def",
		Patches:        nil,
	}

	validDockerfile := filepath.Join(tmpDir, "Dockerfile.valid")
	validContent := strings.Join(
		[]string{
			"FROM ubuntu:24.04",
			"ARG DOCA_APT_REPO=https://linux.mellanox.com/public/repo/doca/3.6.1/ubuntu24.04-64k/arm64-dpu",
			"ARG OVS_SOURCE_URL=" + source.ArchiveURL,
			"ARG OVS_SOURCE_SHA256=" + source.ArchiveSHA256,
		},
		"\n",
	)
	if err := os.WriteFile(validDockerfile, []byte(validContent), 0o600); err != nil {
		t.Fatal(err)
	}

	patcher := newRealPatcher(t)
	if err := patcher.VerifyDockerfilePins(validDockerfile, source); err != nil {
		t.Fatalf("VerifyDockerfilePins(valid) = %v, want nil", err)
	}

	driftedDockerfile := filepath.Join(tmpDir, "Dockerfile.drifted")
	driftedContent := strings.Replace(validContent, "/doca/3.6.1/", "/doca/3.6.2/", 1)
	if err := os.WriteFile(driftedDockerfile, []byte(driftedContent), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := patcher.VerifyDockerfilePins(driftedDockerfile, source); err == nil {
		t.Fatal("VerifyDockerfilePins(drifted DOCA_APT_REPO) = nil, want error")
	}
}

func computeGitTree(t *testing.T, dir string) string {
	t.Helper()

	run := func(args ...string) string {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			testEnvPathPrefix + os.Getenv(testEnvPathName),
			testEnvGitNoSystem,
			testEnvGitGlobalEmpty,
		}

		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, string(out))
		}

		return strings.TrimSpace(string(out))
	}

	run("init", "-q")
	run("add", "-A")
	tree := run("write-tree")
	if err := os.RemoveAll(filepath.Join(dir, ".git")); err != nil {
		t.Fatal(err)
	}

	return tree
}
