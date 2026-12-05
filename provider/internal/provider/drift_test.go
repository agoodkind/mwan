//go:build drift

package provider_test

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/installspec"
	"goodkind.io/mwan/gateway/networkjson"
)

const (
	binaryEnv    = "MWAN_BINARY"
	privateRepo  = "etc/sysrepo"
	enableMarker = "would enable "
	moduleMarker = "installed module "

	stackFixtureDir = "../../../gateway/internal/commandline/testdata/rousette"
	octalBase       = 8
	fileModeBits    = 32
)

type installedFile struct {
	content []byte
	mode    fs.FileMode
}

// The private sysrepo repository is test state, not an installed file.
func walkInstalled(t *testing.T, root string) map[string]installedFile {
	t.Helper()
	installed := map[string]installedFile{}
	err := filepath.WalkDir(
		root,
		func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if relative == privateRepo {
				return fs.SkipDir
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			installed["/"+relative] = installedFile{content: content, mode: info.Mode().Perm()}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return installed
}

func seedStackModules(t *testing.T, root string, modules []roleStackModule) []string {
	t.Helper()
	dirs := []string{}
	for _, module := range modules {
		dir := filepath.Dir(module.Path)
		if slices.Contains(dirs, dir) {
			continue
		}
		dirs = append(dirs, dir)
		if err := os.CopyFS(filepath.Join(root, dir), os.DirFS(stackFixtureDir)); err != nil {
			t.Fatalf("copy %s to %s: %v", stackFixtureDir, dir, err)
		}
	}
	for _, module := range modules {
		if _, err := os.Stat(filepath.Join(root, module.Path)); err != nil {
			t.Fatalf("stat %s: %v", module.Path, err)
		}
	}
	return dirs
}

func TestProviderRoleMatchesMwanInstall(t *testing.T) {
	binary := os.Getenv(binaryEnv)
	if binary == "" {
		t.Fatalf("%s must name the mwan binary built from the same commit", binaryEnv)
	}
	provider := newServer(t, buildCommit, "")

	for _, role := range installspec.Roles() {
		t.Run(
			string(role),
			func(t *testing.T) {
				checkRoleMatchesInstall(t, provider, binary, role)
			},
		)
	}
}

func TestProviderPreservesIPv6AddressMappings(t *testing.T) {
	const instance = "../../../gateway/yang/instances/network-min.json"
	document, err := os.ReadFile(instance)
	if err != nil {
		t.Fatal(err)
	}
	server := newNetworkServer(t)
	state := server.mustReadNetwork(t, string(document))
	canonical := text(t, state, "canonical_content")
	loaded, err := networkjson.Decode([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	wan := loaded.WAN["webpass"]
	if wan.TranslationV6 == nil || wan.TranslationV6.NPT == nil {
		t.Fatal("provider removed the webpass NPTv6 policy")
	}
	mappings := wan.TranslationV6.NPT.AddressMappings
	if len(mappings) != 2 || mappings[0].Name != "service" ||
		mappings[0].ExternalHost.String() != "::1" || mappings[0].Delivery != "local" ||
		mappings[1].Name != "fixed-service" || mappings[1].ExternalAddress.String() != "2001:db8:beef:200::102" ||
		mappings[1].Delivery != "routed" {
		t.Fatalf("provider IPv6 address mappings = %+v", mappings)
	}
}

func checkRoleMatchesInstall(
	t *testing.T,
	provider *protocolServer,
	binary string,
	role installspec.Role,
) {
	root := t.TempDir()
	data, diagnostics := provider.readRole(t, string(role))
	if len(diagnostics) > 0 {
		t.Fatalf("read mwan_role %s: %v", role, diagnostics[0].Detail)
	}
	stackDirs := seedStackModules(t, root, data.StackModules)
	command := exec.Command(binary, "install", "--apply", "--role", string(role), "--root", root)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("mwan install --role %s: %v\n%s", role, err, output)
	}
	installed := walkInstalled(t, root)
	for _, module := range data.StackModules {
		wantInstall := moduleMarker + module.Name + "@" + module.Revision
		if !strings.Contains(string(output), wantInstall) {
			t.Errorf("mwan install output:\n%s\nwant the line %q", output, wantInstall)
		}
	}

	want := map[string]installedFile{}
	for _, file := range data.Files {
		want[file.Path] = installedFile{
			content: []byte(file.Content),
			mode:    parseMode(t, file.Mode),
		}
	}
	for _, module := range data.Modules {
		want[module.Path] = installedFile{
			content: []byte(module.Content),
			mode:    parseMode(t, module.Mode),
		}
	}

	for path, wantFile := range want {
		gotFile, found := installed[path]
		if !found {
			t.Errorf("mwan install did not write %s", path)
			continue
		}
		if !bytes.Equal(gotFile.content, wantFile.content) {
			t.Errorf("%s differs between mwan install and the provider", path)
		}
		if gotFile.mode != wantFile.mode {
			t.Errorf(
				"%s mode = %v from mwan install, %v from the provider",
				path,
				gotFile.mode,
				wantFile.mode,
			)
		}
	}
	for path := range installed {
		// The policy is compared with sysrepo_data below.
		if path == installspec.NACMPolicyPath {
			continue
		}
		if slices.Contains(stackDirs, filepath.Dir(path)) {
			continue
		}
		if _, listed := want[path]; !listed {
			t.Errorf("mwan install wrote %s, which the provider does not list", path)
		}
	}

	spec, _ := installspec.For(role)
	unitNames := make([]string, 0, len(data.Units))
	for _, unit := range data.Units {
		if !slices.Contains(spec.Enable, unit.Name) {
			if slices.Contains(strings.Fields(enableLine(string(output))), unit.Name) {
				t.Errorf(
					"mwan install output enables the not-owned unit %s:\n%s",
					unit.Name,
					output,
				)
			}
		} else {
			unitNames = append(unitNames, unit.Name)
		}
		if !unit.Enabled {
			t.Errorf("unit %s is listed but not enabled", unit.Name)
		}
		for _, path := range unit.Files {
			if _, written := installed[path]; !written {
				t.Errorf("unit %s reads %s, which mwan install did not write", unit.Name, path)
			}
		}
	}
	wantEnable := enableMarker + strings.Join(unitNames, " ")
	if !strings.Contains(string(output), wantEnable) {
		t.Errorf("mwan install output:\n%s\nwant the line %q", output, wantEnable)
	}

	for path, file := range installed {
		if !strings.HasPrefix(path, installspec.SystemdUnitDir+"/") ||
			!strings.HasSuffix(path, ".service") {
			continue
		}
		for line := range strings.SplitSeq(string(file.content), "\n") {
			command, found := strings.CutPrefix(line, "ExecStart=")
			if !found {
				continue
			}
			program := strings.Fields(command)[0]
			if filepath.Base(program) == "mwan" && program != data.BinaryPath {
				t.Errorf(
					"%s starts %s, the provider binary_path is %s",
					path,
					program,
					data.BinaryPath,
				)
			}
		}
	}

	_, policyWritten := installed[installspec.NACMPolicyPath]
	if policyWritten != (len(data.SysrepoData) > 0) {
		t.Errorf(
			"mwan install wrote the policy file = %t, the provider lists %d sysrepo_data entries",
			policyWritten,
			len(data.SysrepoData),
		)
	}

	wantImport := ""
	if len(data.SysrepoData) > 0 {
		datastores := make([]string, 0, len(data.SysrepoData))
		policy := installed[installspec.NACMPolicyPath]
		for _, entry := range data.SysrepoData {
			datastores = append(datastores, entry.Datastore)
			if !bytes.Equal([]byte(entry.Content), policy.content) {
				t.Errorf(
					"sysrepo_data content for %s differs from the policy mwan install wrote",
					entry.Datastore,
				)
			}
			if entry.Module != data.SysrepoData[0].Module {
				t.Errorf(
					"sysrepo_data modules differ: %s and %s",
					entry.Module,
					data.SysrepoData[0].Module,
				)
			}
		}
		wantImport = "imported the " + data.SysrepoData[0].Module + " policy into " + strings.Join(
			datastores,
			" and ",
		)
	}
	if wantImport == "" && strings.Contains(string(output), "imported the") {
		t.Errorf(
			"mwan install imported a policy, and the provider lists no sysrepo_data:\n%s",
			output,
		)
	}
	if wantImport != "" && !strings.Contains(string(output), wantImport) {
		t.Errorf("mwan install output:\n%s\nwant the line %q", output, wantImport)
	}
}

func enableLine(output string) string {
	for line := range strings.SplitSeq(output, "\n") {
		if strings.HasPrefix(line, enableMarker) {
			return line
		}
	}
	return ""
}

func parseMode(t *testing.T, text string) fs.FileMode {
	t.Helper()
	mode, err := strconv.ParseUint(text, octalBase, fileModeBits)
	if err != nil {
		t.Fatalf("file mode %q is not octal: %v", text, err)
	}
	return fs.FileMode(mode)
}
