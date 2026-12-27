package provider_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"

	"goodkind.io/mwan/install"
)

const (
	releaseTag     = "202610050808-b7-b5778cd"
	buildCommit    = "b5778cd"
	amd64MwanHash  = "44838b2f946a1fce70dcbb93ab0436341551339dc90f647f292c57e845094081"
	arm64MwanHash  = "e993c81897d06a45df3bdebace8b96c76bcfa38aa566181212f44dd29fb46ddb"
	amd64StackHash = "ceba3c5af02239e6f15d8b7dd05f12eaf9570acc8c545096ba0aff22a5c468cc"
	arm64StackHash = "547ee05774f5c9be428ef2cf8c8cdc8fc1fe06e61be6362f84e1b9bb2f681fd6"
)

func releaseServer(t *testing.T, checksums string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	server := httptest.NewServer(
		http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			requests.Add(1)
			if request.URL.Path != "/"+releaseTag+"/checksums.txt" {
				http.NotFound(writer, request)

				return
			}

			_, _ = writer.Write([]byte(checksums))
		}),
	)
	t.Cleanup(server.Close)

	return server, &requests
}

func fullChecksums() string {
	lines := []string{
		amd64MwanHash + "  mwan-daemon_linux_amd64.tar.gz",
		arm64MwanHash + "  mwan-daemon_linux_arm64.tar.gz",
		amd64StackHash + "  wanconfig-stack_linux_amd64.tar.gz",
		arm64StackHash + "  wanconfig-stack_linux_arm64.tar.gz",
	}

	return strings.Join(lines, "\n") + "\n"
}

func diagnosticText(diagnostics []*tfprotov6.Diagnostic) string {
	var builder strings.Builder

	for _, diagnostic := range diagnostics {
		builder.WriteString(diagnostic.Summary + ": " + diagnostic.Detail + "\n")
	}

	return builder.String()
}

func TestReleaseReadsArchiveAddressesAndHashes(t *testing.T) {
	t.Parallel()
	server, _ := releaseServer(t, fullChecksums())
	provider := newServer(t, buildCommit, server.URL)

	release, diagnostics := provider.readRelease(t, releaseTag)

	if len(diagnostics) > 0 {
		t.Fatalf("read failed: %s", diagnosticText(diagnostics))
	}

	if release.ArchiveMember != "mwan-daemon" {
		t.Errorf("archive member = %q, want mwan-daemon", release.ArchiveMember)
	}

	want := map[string]archives{
		"amd64": {
			MwanURL:     server.URL + "/" + releaseTag + "/mwan-daemon_linux_amd64.tar.gz",
			MwanSHA256:  amd64MwanHash,
			StackURL:    server.URL + "/" + releaseTag + "/wanconfig-stack_linux_amd64.tar.gz",
			StackSHA256: amd64StackHash,
		},
		"arm64": {
			MwanURL:     server.URL + "/" + releaseTag + "/mwan-daemon_linux_arm64.tar.gz",
			MwanSHA256:  arm64MwanHash,
			StackURL:    server.URL + "/" + releaseTag + "/wanconfig-stack_linux_arm64.tar.gz",
			StackSHA256: arm64StackHash,
		},
	}
	if len(release.Architectures) != len(want) {
		t.Fatalf("architectures = %v, want %v", release.Architectures, want)
	}

	for name, wantArchives := range want {
		got := release.Architectures[name]
		if got.MwanURL != wantArchives.MwanURL || got.MwanSHA256 != wantArchives.MwanSHA256 ||
			got.StackURL != wantArchives.StackURL || got.StackSHA256 != wantArchives.StackSHA256 {
			t.Errorf("architecture %s = %+v, want %+v", name, got, wantArchives)
		}
	}
}

func TestReleaseRejectsAVersionThatDiffersFromTheBuild(t *testing.T) {
	t.Parallel()
	server, requests := releaseServer(t, fullChecksums())
	provider := newServer(t, "aaaaaaa", server.URL)

	_, diagnostics := provider.readRelease(t, releaseTag)

	if !strings.Contains(diagnosticText(diagnostics), "differs from the provider build") {
		t.Fatalf("diagnostics = %q, want a version mismatch", diagnosticText(diagnostics))
	}

	if requests.Load() != 0 {
		t.Errorf("the data source made %d requests before it rejected the version", requests.Load())
	}
}

func TestReleaseRejectsABuildWithoutAReleaseTag(t *testing.T) {
	t.Parallel()
	server, requests := releaseServer(t, fullChecksums())
	provider := newServer(t, "", server.URL)

	_, diagnostics := provider.readRelease(t, releaseTag)

	if !strings.Contains(diagnosticText(diagnostics), "no release version") {
		t.Fatalf("diagnostics = %q, want an unstamped build error", diagnosticText(diagnostics))
	}

	if requests.Load() != 0 {
		t.Errorf("the data source made %d requests", requests.Load())
	}
}

func TestReleaseFailsWhenChecksumsOmitAnArchive(t *testing.T) {
	t.Parallel()
	incomplete := amd64MwanHash + "  mwan-daemon_linux_amd64.tar.gz\n"
	server, _ := releaseServer(t, incomplete)
	provider := newServer(t, buildCommit, server.URL)

	_, diagnostics := provider.readRelease(t, releaseTag)

	if !strings.Contains(diagnosticText(diagnostics), "wanconfig-stack_linux_amd64.tar.gz") {
		t.Fatalf("diagnostics = %q, want the missing archive named", diagnosticText(diagnostics))
	}
}

func TestRoleWANListsFilesUnitsAndModules(t *testing.T) {
	t.Parallel()
	provider := newServer(t, buildCommit, "")

	role, diagnostics := provider.readRole(t, "wan")

	if len(diagnostics) > 0 {
		t.Fatalf("read failed: %s", diagnosticText(diagnostics))
	}

	paths := make(map[string]string, len(role.Files))
	for _, file := range role.Files {
		paths[file.Path] = file.Mode
	}

	const nmSFConf = "/etc/NetworkManager/conf.d/41-mwan-sf.conf"

	for _, wantPath := range []string{
		"/etc/systemd/system/mwan-daemon.service",
		"/etc/systemd/system/mwan-link-setup.service",
		"/etc/sysctl.d/99-quiet-console.conf",
		nmSFConf,
	} {
		if paths[wantPath] != "0644" {
			t.Errorf("file %s has mode %q, want 0644", wantPath, paths[wantPath])
		}
	}

	if _, listed := paths[install.NACMPolicyPath]; listed {
		t.Error("files lists the NACM policy, which sysrepo_data provides")
	}

	owners := map[string][]string{}

	for _, unit := range role.Units {
		for _, path := range unit.Files {
			owners[path] = append(owners[path], unit.Name)
		}
	}

	for _, file := range role.Files {
		if file.Path == nmSFConf {
			if len(owners[file.Path]) != 0 {
				t.Errorf(
					"file %s is in the files of units %v, want zero",
					file.Path,
					owners[file.Path],
				)
			}

			continue
		}

		if len(owners[file.Path]) != 1 {
			t.Errorf(
				"file %s is in the files of units %v, want exactly one",
				file.Path,
				owners[file.Path],
			)
		}
	}

	for _, name := range []string{"systemd-sysctl.service"} {
		var found bool

		for _, unit := range role.Units {
			if unit.Name == name {
				found = unit.Enabled && unit.Active && len(unit.Files) == 1
			}
		}

		if !found {
			t.Errorf("unit %s is missing, or not enabled and active with one file", name)
		}
	}

	if role.BinaryPath != "/usr/local/bin/mwan-daemon" {
		t.Errorf("binary path = %q, want /usr/local/bin/mwan-daemon", role.BinaryPath)
	}

	units := map[string]roleUnit{}

	for _, unit := range role.Units {
		units[unit.Name] = unit
	}

	daemonUnit := units["mwan-daemon.service"]
	wantDaemonFiles := []string{"/etc/systemd/system/mwan-daemon.service"}
	if !slices.Equal(daemonUnit.Files, wantDaemonFiles) {
		t.Errorf("mwan-daemon.service files = %v, want %v", daemonUnit.Files, wantDaemonFiles)
	}

	if !daemonUnit.Enabled || !daemonUnit.Active {
		t.Errorf(
			"mwan-daemon.service enabled=%v active=%v, want both true",
			daemonUnit.Enabled,
			daemonUnit.Active,
		)
	}

	linkSetup := units["mwan-link-setup.service"]
	wantLinkSetupFiles := []string{"/etc/systemd/system/mwan-link-setup.service"}
	if !slices.Equal(linkSetup.Files, wantLinkSetupFiles) {
		t.Errorf("mwan-link-setup.service files = %v, want %v", linkSetup.Files, wantLinkSetupFiles)
	}

	if !linkSetup.Enabled || !linkSetup.Active {
		t.Errorf(
			"mwan-link-setup.service enabled=%v active=%v, want both true",
			linkSetup.Enabled,
			linkSetup.Active,
		)
	}

	if len(role.SysrepoData) != 2 || role.SysrepoData[0].Datastore != "startup" ||
		role.SysrepoData[1].Datastore != "running" ||
		role.SysrepoData[0].Module != "ietf-netconf-acm" {
		t.Errorf(
			"sysrepo data = %+v, want the NACM policy imports in startup and running datastores",
			role.SysrepoData,
		)
	}

	var natFeatures []string

	for _, module := range role.Modules {
		if strings.HasPrefix(module.File, "ietf-nat@") {
			natFeatures = module.Features
			if !strings.HasPrefix(module.Path, "/usr/local/share/wanconfig/yang/") {
				t.Errorf("module path = %q, want the wanconfig schema directory", module.Path)
			}
		}
	}

	if len(natFeatures) != 4 {
		t.Errorf("ietf-nat features = %v, want the four translation features", natFeatures)
	}

	const rousetteDir = "/opt/mwan-wanconfig/share/yang/modules/rousette/"
	wantStackModules := []roleStackModule{
		{
			Name:     "ietf-restconf",
			Revision: "2017-01-26",
			Path:     rousetteDir + "ietf-restconf@2017-01-26.yang",
			Features: []string{},
		},
		{
			Name:     "ietf-restconf-monitoring",
			Revision: "2017-01-26",
			Path:     rousetteDir + "ietf-restconf-monitoring@2017-01-26.yang",
			Features: []string{},
		},
		{
			Name:     "ietf-yang-patch",
			Revision: "2017-02-22",
			Path:     rousetteDir + "ietf-yang-patch@2017-02-22.yang",
			Features: []string{},
		},
		{
			Name:     "ietf-subscribed-notifications",
			Revision: "2019-09-09",
			Path:     rousetteDir + "ietf-subscribed-notifications@2019-09-09.yang",
			Features: []string{},
		},
		{
			Name:     "ietf-restconf-subscribed-notifications",
			Revision: "2019-11-17",
			Path:     rousetteDir + "ietf-restconf-subscribed-notifications@2019-11-17.yang",
			Features: []string{},
		},
	}
	if !reflect.DeepEqual(role.StackModules, wantStackModules) {
		t.Errorf("stack_yang_modules = %+v, want %+v", role.StackModules, wantStackModules)
	}
}

func TestRoleRejectsAnUnknownRole(t *testing.T) {
	t.Parallel()
	provider := newServer(t, buildCommit, "")

	_, diagnostics := provider.readRole(t, "gateway")

	if len(diagnostics) == 0 {
		t.Fatal("an unknown role was accepted")
	}
}
