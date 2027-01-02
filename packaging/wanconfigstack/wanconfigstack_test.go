package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/goreleaser/nfpm/v2"
	"github.com/goreleaser/nfpm/v2/deb"
	"github.com/goreleaser/nfpm/v2/files"

	execrunner "goodkind.io/mwan/packaging/internal/exec"
	osfs "goodkind.io/mwan/packaging/internal/fs"
)

func testBuilder(t *testing.T) *builder {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	return &builder{
		log:           log,
		pins:          map[string]string{},
		outDir:        t.TempDir(),
		arch:          "amd64",
		jobs:          1,
		sourceBaseURL: defaultSourceBaseURL,
		httpClient:    nil,
		runner:        execrunner.NewRunner(),
		fs:            osfs.New(),
		stderr:        io.Discard,
		versions:      map[string]string{},
	}
}

// TestBuildDependsReadsTheUpstreamSysrepoTemplate pins that the upstream
// sysrepo v3.7.11 control file yields every Build-Depends package name,
// without version constraints, in template order.
func TestBuildDependsReadsTheUpstreamSysrepoTemplate(t *testing.T) {
	t.Parallel()
	names, err := testBuilder(t).buildDepends(
		context.Background(),
		filepath.Join("testdata", "sysrepo-control"),
	)
	if err != nil {
		t.Fatalf("buildDepends: %v", err)
	}

	want := []string{
		"cmake",
		"debhelper",
		"libyang-dev",
		"libsystemd-dev",
		"pkg-config",
		"libcmocka-dev",
		"valgrind",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("buildDepends = %v, want %v", names, want)
	}
}

// TestPortInstallFilesGlobsTheAmd64MultiarchDirectory pins that the upstream
// sysrepo v3.7.11 install files lose every literal amd64 multiarch path, and
// that a file without one keeps its bytes.
func TestPortInstallFilesGlobsTheAmd64MultiarchDirectory(t *testing.T) {
	t.Parallel()
	templateDir := t.TempDir()

	upstream := map[string]string{
		"libsysrepo7.install":    "usr/lib/*/*.so.*\nusr/share/yang/modules/sysrepo\nusr/lib/x86_64-linux-gnu/sysrepo/plugins\netc/sysrepo\n",
		"sysrepo-tools.install":  "usr/bin/sysrepoctl\nusr/lib/x86_64-linux-gnu/sysrepo-plugind/plugins\nusr/lib/systemd/system/sysrepo-plugind.service\n",
		"libsysrepo-dev.install": "usr/lib/*/*.so\nusr/lib/*/pkgconfig/sysrepo.pc\nusr/include/*.h\n",
	}
	for name, content := range upstream {
		if err := os.WriteFile(
			filepath.Join(templateDir, name),
			[]byte(content),
			0o600,
		); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	if err := testBuilder(t).portInstallFiles(context.Background(), templateDir); err != nil {
		t.Fatalf("portInstallFiles: %v", err)
	}

	want := map[string]string{
		"libsysrepo7.install":    "usr/lib/*/*.so.*\nusr/share/yang/modules/sysrepo\nusr/lib/*/sysrepo/plugins\netc/sysrepo\n",
		"sysrepo-tools.install":  "usr/bin/sysrepoctl\nusr/lib/*/sysrepo-plugind/plugins\nusr/lib/systemd/system/sysrepo-plugind.service\n",
		"libsysrepo-dev.install": upstream["libsysrepo-dev.install"],
	}
	for name, wantContent := range want {
		got, err := os.ReadFile(filepath.Join(templateDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}

		if string(got) != wantContent {
			t.Fatalf("%s = %q, want %q", name, got, wantContent)
		}
	}
}

// TestProjectVersionReadsNghttp2Asio pins the version derivation for the one
// component pinned to a commit.
func TestProjectVersionReadsNghttp2Asio(t *testing.T) {
	t.Parallel()
	version, ok := projectVersion(
		"cmake_minimum_required(VERSION 3.0)\nproject(nghttp2-asio VERSION 0.0.90)\n",
	)
	if !ok || version != "0.0.90" {
		t.Fatalf("projectVersion = %q, %v; want 0.0.90, true", version, ok)
	}

	if _, ok := projectVersion("project(rousette LANGUAGES CXX)\n"); ok {
		t.Fatal("projectVersion accepted a project() line without VERSION")
	}
}

// TestOwnerOfFollowsMergedUsrAliases pins that a library found under /lib
// resolves to the package that registered it under /usr/lib, which is how
// the dpkg database records files on a merged-/usr system.
func TestOwnerOfFollowsMergedUsrAliases(t *testing.T) {
	t.Parallel()
	owners := map[string]string{"/usr/lib/x86_64-linux-gnu/libyang.so.3.9.14": "libyang3"}
	pkg, ok := ownerOf("/lib/x86_64-linux-gnu/libyang.so.3.9.14", owners)
	if !ok || pkg != "libyang3" {
		t.Fatalf("ownerOf = %q, %v; want libyang3, true", pkg, ok)
	}

	if _, ok := ownerOf("/lib/x86_64-linux-gnu/libnone.so.1", owners); ok {
		t.Fatal("ownerOf accepted a path no package owns")
	}
}

// TestStageContentsKeepsSymlinksAndMarksLoaderConf pins that a staged cmake
// install becomes package contents with directories, symlinks preserved as
// symlinks, and the loader conf typed as configuration and naming the
// staged library directory.
func TestStageContentsKeepsSymlinksAndMarksLoaderConf(t *testing.T) {
	t.Parallel()
	stage := t.TempDir()
	libDir := filepath.Join(stage, stackPrefix, "lib")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(libDir, "libyang-cpp.so.4"),
		[]byte("elf"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("libyang-cpp.so.4", filepath.Join(libDir, "libyang-cpp.so")); err != nil {
		t.Fatal(err)
	}

	if err := testBuilder(t).writeLoaderConf(context.Background(), stage); err != nil {
		t.Fatalf("writeLoaderConf: %v", err)
	}

	contents, err := testBuilder(t).stageContents(context.Background(), stage)
	if err != nil {
		t.Fatalf("stageContents: %v", err)
	}

	byDestination := map[string]*files.Content{}

	for _, content := range contents {
		byDestination[content.Destination] = content
	}

	link := byDestination[stackPrefix+"/lib/libyang-cpp.so"]
	if link == nil || link.Type != files.TypeSymlink || link.Source != "libyang-cpp.so.4" {
		t.Fatalf("symlink content = %+v", link)
	}

	if dir := byDestination[stackPrefix+"/lib"]; dir == nil || dir.Type != files.TypeDir {
		t.Fatalf("dir content = %+v", dir)
	}

	conf := byDestination[loaderConfPath]
	if conf == nil || conf.Type != files.TypeConfig {
		t.Fatalf("loader conf content = %+v", conf)
	}

	text, err := os.ReadFile(conf.Source)
	if err != nil {
		t.Fatal(err)
	}

	if strings.TrimSpace(string(text)) != stackPrefix+"/lib" {
		t.Fatalf("loader conf = %q, want %s/lib", text, stackPrefix)
	}
}

// TestWriteBundleRoundTrips pins the bundle layout a consumer unpacks: the
// manifest first, then each package under debs/, with the manifest naming
// the package, version, architecture, sha256, and member path.
func TestWriteBundleRoundTrips(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	debPath := filepath.Join(dir, "libyang3_3.13.6-1_amd64.deb")
	if err := os.WriteFile(debPath, []byte("deb bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	b := testBuilder(t)
	sum, err := b.fileSHA256(context.Background(), debPath)
	if err != nil {
		t.Fatal(err)
	}

	members := []bundleMember{{name: "libyang3", version: "3.13.6-1", path: debPath, sha256: sum}}
	var archive bytes.Buffer
	if err := b.writeBundle(
		context.Background(),
		&archive,
		manifest("amd64", members),
		members,
	); err != nil {
		t.Fatalf("writeBundle: %v", err)
	}

	gz, err := gzip.NewReader(&archive)
	if err != nil {
		t.Fatal(err)
	}

	reader := tar.NewReader(gz)
	got := map[string]string{}
	order := []string{}

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}

		got[header.Name] = string(content)
		order = append(order, header.Name)
	}

	if !slices.Equal(order, []string{manifestName, "debs/libyang3_3.13.6-1_amd64.deb"}) {
		t.Fatalf("members = %v", order)
	}

	if got["debs/libyang3_3.13.6-1_amd64.deb"] != "deb bytes" {
		t.Fatalf("package member = %q", got["debs/libyang3_3.13.6-1_amd64.deb"])
	}

	wantLine := "libyang3 3.13.6-1 amd64 " + sum + " debs/libyang3_3.13.6-1_amd64.deb"
	if !strings.Contains(got[manifestName], wantLine) {
		t.Fatalf("manifest = %q, want line %q", got[manifestName], wantLine)
	}
}

// writeTestDeb builds a minimal real Debian package with nfpm, the same
// packager the build uses, so debIdentity reads it the production way.
func writeTestDeb(t *testing.T, dir, name, version string) string {
	t.Helper()
	info := nfpm.WithDefaults(&nfpm.Info{
		Name:        name,
		Arch:        "amd64",
		Platform:    "linux",
		Version:     version,
		Maintainer:  "test <test@example.com>",
		Description: "test package",
	})
	if err := nfpm.PrepareForPackager(info, "deb"); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, name+"_"+version+"_amd64.deb")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := deb.Default.Package(info, out); err != nil {
		_ = out.Close()
		t.Fatal(err)
	}

	if err := out.Close(); err != nil {
		t.Fatal(err)
	}

	return path
}

// TestCollectRuntimeMembersRefusesDuplicatesAndNamesMissing pins the
// collection contract behind the bundle: a second package matching an
// already-collected runtime slot fails the build, missing slots fail, and
// bumped SONAME runtime packages are accepted while -dev and -tools are skipped.
func TestCollectRuntimeMembersRefusesDuplicatesAndNamesMissing(t *testing.T) {
	t.Parallel()
	b := testBuilder(t)
	first := writeTestDeb(t, t.TempDir(), "libyang3", "3.13.6-1")
	duplicate := writeTestDeb(t, t.TempDir(), "libyang5", "5.4.9-1")
	if _, err := b.collectRuntimeMembers(
		context.Background(),
		[]string{first, duplicate},
	); !errors.Is(err, errDuplicatePackage) {
		t.Fatalf("duplicate error = %v, want %v", err, errDuplicatePackage)
	}

	if _, err := b.collectRuntimeMembers(
		context.Background(),
		[]string{first},
	); !errors.Is(err, errMissingPackage) {
		t.Fatalf("missing error = %v, want %v", err, errMissingPackage)
	}

	fullDir := t.TempDir()
	complete := []string{
		writeTestDeb(t, fullDir, "libyang5", "5.4.9-1"),
		writeTestDeb(t, fullDir, "libyang-dev", "5.4.9-1"),
		writeTestDeb(t, fullDir, "libyang-tools", "5.4.9-1"),
		writeTestDeb(t, fullDir, "libsysrepo8", "5.2.27-1"),
		writeTestDeb(t, fullDir, "libsysrepo-dev", "5.2.27-1"),
		writeTestDeb(t, fullDir, "sysrepo-tools", "5.2.27-1"),
		writeTestDeb(t, fullDir, "mwan-wanconfig-libyang-cpp", "12.0.0"),
		writeTestDeb(t, fullDir, "mwan-wanconfig-sysrepo-cpp", "11.0.0"),
		writeTestDeb(t, fullDir, "mwan-wanconfig-nghttp2-asio", "0.0.90+gite877868abe"),
		writeTestDeb(t, fullDir, "mwan-wanconfig-rousette", "2.0.0"),
		writeTestDeb(t, fullDir, "libdocopt0", "0.6.3-5"),
		writeTestDeb(t, fullDir, "libfmt10", "10.1.1+ds1-4"),
		writeTestDeb(t, fullDir, "libspdlog1.15", "1:1.15.2+ds-2"),
	}
	members, err := b.collectRuntimeMembers(context.Background(), complete)
	if err != nil {
		t.Fatalf("collectRuntimeMembers(complete): %v", err)
	}

	if len(members) != len(runtimeSlots()) {
		t.Fatalf("collected %d runtime members, want %d", len(members), len(runtimeSlots()))
	}
}

func TestDebFileNameStripsEpoch(t *testing.T) {
	t.Parallel()

	got := debFileName("libspdlog1.15", "1:1.15.2+ds-2", "arm64")
	want := "libspdlog1.15_1.15.2+ds-2_arm64.deb"
	if got != want {
		t.Fatalf("debFileName = %q, want %q", got, want)
	}
}

func TestExtractSourceArchiveStripsTopDirAndRejectsEscapes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "source.tar.gz")
	writeSourceArchive(
		t,
		archivePath,
		[]tar.Header{
			{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader},
			{Name: "repo-abc123/", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "repo-abc123/CMakeLists.txt", Typeflag: tar.TypeReg, Mode: 0o644},
			{
				Name:     "repo-abc123/sub/link",
				Typeflag: tar.TypeSymlink,
				Linkname: "../CMakeLists.txt",
			},
		},
		map[string]string{
			"repo-abc123/CMakeLists.txt": "project(nghttp2-asio VERSION 0.0.90)\n",
		},
	)

	dest := filepath.Join(dir, "out")
	if err := testBuilder(t).extractSourceArchive(
		context.Background(),
		archivePath,
		dest,
	); err != nil {
		t.Fatalf("extractSourceArchive: %v", err)
	}

	content, err := os.ReadFile(filepath.Join(dest, "CMakeLists.txt"))
	if err != nil {
		t.Fatalf("read extracted file: %v", err)
	}

	if !strings.Contains(string(content), "0.0.90") {
		t.Fatalf("extracted content = %q", content)
	}

	for _, bad := range []tar.Header{
		{Name: "../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "repo-abc123/../../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "repo-abc123/badlink", Typeflag: tar.TypeSymlink, Linkname: "../../etc/passwd"},
	} {
		badArchive := filepath.Join(t.TempDir(), "bad.tar.gz")
		writeSourceArchive(t, badArchive, []tar.Header{bad}, map[string]string{bad.Name: "x"})
		err := testBuilder(t).extractSourceArchive(
			context.Background(),
			badArchive,
			filepath.Join(t.TempDir(), "out"),
		)
		if !errors.Is(err, errArchivePathEscape) {
			t.Fatalf("bad member %q error = %v, want %v", bad.Name, err, errArchivePathEscape)
		}
	}
}

func writeSourceArchive(
	t *testing.T,
	path string,
	headers []tar.Header,
	bodies map[string]string,
) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	gzipWriter := gzip.NewWriter(file)
	tarWriter := tar.NewWriter(gzipWriter)

	for _, header := range headers {
		body := bodies[header.Name]
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(body))
		}

		if err := tarWriter.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}

		if header.Typeflag == tar.TypeReg {
			if _, err := tarWriter.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestElfNeededSkipsFilesTooShortForAHeader pins that a staged tree holding
// text and data files shorter than an ELF header, as a cmake install of
// headers and pkg-config files can, is walked without error.
func TestElfNeededSkipsFilesTooShortForAHeader(t *testing.T) {
	t.Parallel()
	stage := t.TempDir()
	if err := os.WriteFile(filepath.Join(stage, "empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(stage, "version"), []byte("3.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(stage, "libyang.pc"),
		[]byte("Name: libyang\nVersion: 3.13.6\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	needed, err := testBuilder(t).elfNeeded(context.Background(), stage)
	if err != nil {
		t.Fatalf("elfNeeded: %v", err)
	}

	if len(needed) != 0 {
		t.Fatalf("elfNeeded = %v, want none", needed)
	}
}

// Reject unrelated files and parent directory components before extraction.
func TestUnpackBundleRejectsForeignMembers(t *testing.T) {
	t.Parallel()

	for _, member := range []string{"../../etc/passwd.deb", "debs/../escape.deb", "notes.txt"} {
		t.Run(
			member,
			func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				bundlePath := filepath.Join(dir, "bundle.tar.gz")
				writeTestBundle(t, bundlePath, member)
				root := filepath.Join(dir, "unpack")
				err := testBuilder(t).unpackBundle(context.Background(), bundlePath, root)
				if !errors.Is(err, errBundleMember) {
					t.Fatalf("unpackBundle error = %v, want %v", err, errBundleMember)
				}

				if _, statErr := os.Stat(root); !errors.Is(statErr, fs.ErrNotExist) {
					t.Fatalf("unpack root exists after a rejected member: stat = %v", statErr)
				}
			},
		)
	}
}

// writeTestBundle writes a gzip tar holding the manifest and one member.
func writeTestBundle(t *testing.T, path string, member string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	b := testBuilder(t)
	if err := b.writeMember(
		context.Background(),
		tw,
		manifestName,
		[]byte("# manifest\n"),
	); err != nil {
		t.Fatal(err)
	}

	if err := b.writeMember(context.Background(), tw, member, []byte("payload")); err != nil {
		t.Fatal(err)
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestParseFlagsRequiresEveryPin pins that a missing pin or output directory
// refuses to run rather than building with a blank version.
func TestParseFlagsRequiresEveryPin(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := parseFlags(log, []string{"-out", "/tmp/x"}); err == nil {
		t.Fatal("parseFlags accepted missing pins")
	}

	args := []string{"-out", "/tmp/x"}
	expectedPins := 0

	for _, comp := range components {
		if comp.pinVar != "" {
			args = append(args, "-"+comp.pinVar, "v1")
			expectedPins++
		}

		args = append(args, "-"+comp.commitVar, strings.Repeat("a", 40))
		expectedPins++
	}

	opts, err := parseFlags(log, args)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}

	if opts.outDir != "/tmp/x" || len(opts.pins) != expectedPins {
		t.Fatalf("parseFlags = %+v", opts)
	}

	short := []string{"-out", "/tmp/x"}

	for _, comp := range components {
		if comp.pinVar != "" {
			short = append(short, "-"+comp.pinVar, "v1")
		}

		short = append(short, "-"+comp.commitVar, "e877868abe")
	}

	if _, err := parseFlags(log, short); err == nil {
		t.Fatal("parseFlags accepted a truncated commit pin")
	}

	verify, err := parseFlags(log, []string{"-verify", "/out/wanconfig-stack_linux_amd64.tar.gz"})
	if err != nil {
		t.Fatalf("parseFlags verify: %v", err)
	}

	if verify.verifyBundle != "/out/wanconfig-stack_linux_amd64.tar.gz" {
		t.Fatalf("parseFlags verify = %+v", verify)
	}
}

func TestParseFlagsSupportsComponentStages(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, comp := range components {
		t.Run(
			comp.name,
			func(t *testing.T) {
				t.Parallel()
				args := []string{"-component", comp.name}
				wantPins := 1
				if comp.pinVar != "" {
					args = append(args, "-"+comp.pinVar, "v1")
					wantPins = 2
				}

				args = append(args, "-"+comp.commitVar, strings.Repeat("a", 40))
				opts, err := parseFlags(log, args)
				if err != nil {
					t.Fatal(err)
				}

				if opts.component != comp.name || len(opts.pins) != wantPins {
					t.Fatalf("component options = %+v", opts)
				}

				if _, err := parseFlags(log, args[:len(args)-2]); err == nil {
					t.Fatal("component build accepted a missing commit")
				}
			},
		)
	}

	if _, err := parseFlags(log, []string{"-bundle-only", "-out", "/bundle"}); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"-component", "unknown"},
		{"-bundle-only"},
		{"-verify", "/bundle/input.tar.gz", "-component", "libyang"},
		{"-verify", "/bundle/input.tar.gz", "-bundle-only"},
		{"-component", "libyang", "-bundle-only"},
	} {
		if _, err := parseFlags(log, args); err == nil {
			t.Fatalf("accepted incompatible or incomplete arguments: %v", args)
		}
	}
}

func TestFailedVerificationDoesNotExportBundle(t *testing.T) {
	t.Parallel()
	b := testBuilder(t)
	source := filepath.Join(t.TempDir(), "wanconfig-stack_linux_amd64.tar.gz")
	writeTestBundle(t, source, "notes.txt")
	opts, err := parseFlags(b.log, []string{"-verify", source, "-out", b.outDir})
	if err != nil {
		t.Fatal(err)
	}

	if err := b.execute(context.Background(), opts); !errors.Is(err, errBundleMember) {
		t.Fatalf("verification error = %v, want %v", err, errBundleMember)
	}

	entries, err := os.ReadDir(b.outDir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 0 {
		t.Fatalf("failed verification exported files: %v", entries)
	}
}

func TestExportVerifiedPreservesBundleBytes(t *testing.T) {
	t.Parallel()
	b := testBuilder(t)
	source := filepath.Join(t.TempDir(), "wanconfig-stack_linux_amd64.tar.gz")
	writeManifestBundle(
		t,
		source,
		[]testBundlePackage{
			{
				name:    "mwan-wanconfig-rousette",
				member:  "debs/mwan-wanconfig-rousette_1.0_amd64.deb",
				payload: []byte("rousette"),
			},
			{
				name:    "libfmt10",
				member:  "debs/libfmt10_10.1_amd64.deb",
				payload: []byte("libfmt"),
			},
		},
	)
	if err := b.exportVerified(context.Background(), source); err != nil {
		t.Fatal(err)
	}

	want, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(b.outDir, filepath.Base(source))
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, want) {
		t.Fatal("export changed the bundle bytes")
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o644 {
		t.Fatalf("export permissions = %v, want 0644", info.Mode().Perm())
	}

	entries, err := os.ReadDir(b.outDir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 2 {
		t.Fatalf("export entries = %d, want 2 (bundle and stack-debs): %v", len(entries), entries)
	}

	debEntries, err := os.ReadDir(filepath.Join(b.outDir, stackDebsDir))
	if err != nil {
		t.Fatal(err)
	}

	if len(debEntries) != 1 || debEntries[0].Name() != "mwan-wanconfig-rousette_1.0_amd64.deb" {
		t.Fatalf(
			"stack-debs entries = %v, want only custom mwan-wanconfig-rousette deb",
			debEntries,
		)
	}
}

type testBundlePackage struct {
	name    string
	member  string
	payload []byte
	sha256  string
}

func writeManifestBundle(t *testing.T, path string, pkgs []testBundlePackage) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	b := testBuilder(t)

	var manifestBuf strings.Builder
	manifestBuf.WriteString("# package version architecture sha256 file\n")

	for _, pkg := range pkgs {
		digest := pkg.sha256
		if digest == "" {
			sum := sha256.Sum256(pkg.payload)
			digest = hex.EncodeToString(sum[:])
		}

		fmt.Fprintf(&manifestBuf, "%s 1.0 amd64 %s %s\n", pkg.name, digest, pkg.member)
	}

	if err := b.writeMember(
		context.Background(),
		tw,
		manifestName,
		[]byte(manifestBuf.String()),
	); err != nil {
		t.Fatal(err)
	}

	for _, pkg := range pkgs {
		if err := b.writeMember(context.Background(), tw, pkg.member, pkg.payload); err != nil {
			t.Fatal(err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExportVerifiedRejectsManifestDigestMismatch(t *testing.T) {
	t.Parallel()
	b := testBuilder(t)
	source := filepath.Join(t.TempDir(), "wanconfig-stack_linux_amd64.tar.gz")
	writeManifestBundle(
		t,
		source,
		[]testBundlePackage{
			{
				name:    "mwan-wanconfig-rousette",
				member:  "debs/mwan-wanconfig-rousette_1.0_amd64.deb",
				payload: []byte("corrupted"),
				sha256:  strings.Repeat("0", 64),
			},
		},
	)

	if err := b.exportVerified(context.Background(), source); !errors.Is(err, errManifestDigest) {
		t.Fatalf("exportVerified error = %v, want %v", err, errManifestDigest)
	}
}
