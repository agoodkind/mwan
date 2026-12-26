package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	"goodkind.io/mwan/daemon/internal/present"
	"goodkind.io/mwan/daemon/internal/restconf"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/networkload"
)

// This test loads each bundled network document and generates the values
// that the gateway would publish. It compares the input and published
// values by YANG list key and allows fields that the gateway derives.

const networkInstanceGlob = "../../yang/instances/*.json"

// Use each YANG list's key in the flattened path. Reject lists without a known key.
var networkListKeys = map[string][]string{
	"policy":             {"name"},
	"interface":          {"name"},
	"options":            {"name"},
	"static-mapping":     {"external"},
	"address-mapping":    {"name"},
	"address":            {"ip"},
	"forwarding-address": {"address"},
	"goodkind-mwan-steering:forwarding-address": {"address"},
	"goodkind-mwan-steering:route":              {"destination"},
	"file":                                      {"kind"},
	"section":                                   {"index"},
	"entry":                                     {"index"},
	"management-service":                        {"protocol", "port"},
	"bgp-session":                               {"name"},
	"import":                                    {"prefix"},
	"export":                                    {"prefix"},
}

// Allow these fields outside the input document. The published tree derives them.
var servedOnlyPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/ietf-interfaces:interfaces/interface\[name='[^']+'\]/enabled$`),
	regexp.MustCompile(
		`^/ietf-interfaces:interfaces/interface\[name='[^']+'\]/ietf-ip:ipv[46]/enabled$`,
	),
	regexp.MustCompile(
		`^/ietf-interfaces:interfaces/interface\[name='[^']+'\]/goodkind-mwan-steering:owner$`,
	),
	regexp.MustCompile(
		`^/ietf-interfaces:interfaces/interface\[name='[^']+'\]/goodkind-mwan-steering:steering/enabled$`,
	),
	regexp.MustCompile(
		`^/ietf-interfaces:interfaces/interface\[name='[^']+'\]/goodkind-mwan-steering:steering/probe-policy$`,
	),
	regexp.MustCompile(
		`^/ietf-interfaces:interfaces/interface\[name='[^']+'\]/goodkind-mwan-steering:wan/v4-source$`,
	),
	regexp.MustCompile(`^/ietf-nat:nat/`),
	regexp.MustCompile(`^/goodkind-mwan-steering:daemon/`),
	regexp.MustCompile(`/firewall/management-service\[protocol='[^']+'\]\[port='[0-9]+'\]$`),
}

type leafPair struct {
	path  string
	value string
}

func TestPublishedTreeCarriesEveryNetworkLeaf(t *testing.T) {
	t.Parallel()
	documents, err := filepath.Glob(networkInstanceGlob)
	if err != nil {
		t.Fatalf("glob network documents: %v", err)
	}

	if len(documents) == 0 {
		t.Fatalf("no network document matches %s", networkInstanceGlob)
	}

	schemaDir := networkSchemaDirForTest(t)

	for _, document := range documents {
		t.Run(
			filepath.Base(document),
			func(t *testing.T) {
				t.Parallel()
				raw, err := os.ReadFile(document)
				if err != nil {
					t.Fatalf("read %s: %v", document, err)
				}

				inFile := flattenNetworkJSON(t, raw)
				served := withoutServedOnlyPairs(
					itemPairs(servedConfigItems(t, document, schemaDir)),
					inFile,
				)
				compareLeafSets(t, inFile, served)
			},
		)
	}
}

// Use the schema modules embedded in the gateway binary.
func networkSchemaDirForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := yangpub.WriteSchema(dir); err != nil {
		t.Fatalf("write the embedded schema: %v", err)
	}

	return dir
}

func servedConfigItems(t *testing.T, document string, schemaDir string) []wanconfig.Item {
	t.Helper()
	loaded, err := networkload.Load(document, schemaDir)
	if err != nil {
		t.Fatalf("load %s: %v", document, err)
	}

	var cfg config.Config
	loaded.Apply(&cfg)
	moduleConfigs, err := buildDaemonModuleConfigs(cfg.Daemon, "wan", kerneldp.New())
	if err != nil {
		t.Fatalf("build wan module configs: %v", err)
	}

	gateway, ok, err := restconf.GatewayFromModuleConfigs(&cfg, moduleConfigs)
	if err != nil {
		t.Fatalf("project gateway: %v", err)
	}

	if !ok {
		t.Fatal("projection found no wan role configuration")
	}

	items, err := wanconfig.ConfigItems(gateway)
	if err != nil {
		t.Fatalf("build items: %v", err)
	}

	return items
}

func itemPairs(items []wanconfig.Item) []leafPair {
	pairs := make([]leafPair, 0, len(items))
	for _, item := range items {
		pairs = append(pairs, leafPair{path: item.Path, value: item.Value})
	}

	return pairs
}

// Compare a derived leaf when the document also supplies it.
func withoutServedOnlyPairs(pairs []leafPair, inFile []leafPair) []leafPair {
	kept := make([]leafPair, 0, len(pairs))
	for _, pair := range pairs {
		servedOnly := false

		for _, pattern := range servedOnlyPaths {
			if pattern.MatchString(pair.path) {
				servedOnly = !slices.Contains(inFile, pair)

				break
			}
		}

		if !servedOnly {
			kept = append(kept, pair)
		}
	}

	return kept
}

func flattenNetworkJSON(t *testing.T, raw []byte) []leafPair {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		t.Fatalf("decode document: %v", err)
	}

	var pairs []leafPair
	flattenObject(t, "", root, &pairs)

	return pairs
}

func flattenObject(t *testing.T, path string, object map[string]any, pairs *[]leafPair) {
	t.Helper()

	for _, name := range slices.Sorted(maps.Keys(object)) {
		flattenMember(t, path+"/"+name, name, object[name], pairs)
	}
}

func flattenMember(t *testing.T, path string, name string, value any, pairs *[]leafPair) {
	t.Helper()
	switch typed := value.(type) {
	case map[string]any:
		flattenObject(t, path, typed, pairs)
	case []any:
		flattenArray(t, path, name, typed, pairs)
	default:
		*pairs = append(*pairs, leafPair{path: path, value: scalarText(t, path, typed)})
	}
}

func flattenArray(t *testing.T, path string, name string, elements []any, pairs *[]leafPair) {
	t.Helper()

	for _, element := range elements {
		entry, isEntry := element.(map[string]any)
		if !isEntry {
			*pairs = append(*pairs, leafPair{path: path, value: scalarText(t, path, element)})

			continue
		}

		keyLeaves, known := networkListKeys[name]
		if !known {
			t.Fatalf("list %s has no key in networkListKeys; add its key", path)
		}

		entryPath := path

		for _, keyLeaf := range keyLeaves {
			keyValue, present := entry[keyLeaf]
			if !present {
				t.Fatalf("list %s has an entry with no %s", path, keyLeaf)
			}

			entryPath += "[" + keyLeaf + "='" + scalarText(t, path, keyValue) + "']"
		}

		for _, leaf := range slices.Sorted(maps.Keys(entry)) {
			if slices.Contains(keyLeaves, leaf) {
				continue
			}

			flattenMember(t, entryPath+"/"+leaf, leaf, entry[leaf], pairs)
		}
	}
}

func scalarText(t *testing.T, path string, value any) string {
	t.Helper()
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case bool:
		if typed {
			return "true"
		}

		return "false"
	default:
		t.Fatalf("%s holds %T, which no leaf of this model encodes", path, value)

		return ""
	}
}

// Compare leaf values without requiring the datastore to preserve leaf-list order.
func compareLeafSets(t *testing.T, inFile []leafPair, served []leafPair) {
	t.Helper()
	fileLines := renderPairs(inFile)
	servedLines := renderPairs(served)
	if slices.Equal(fileLines, servedLines) {
		return
	}

	t.Fatalf(
		"served tree and file differ\nin file, not served:\n  %s\nserved, not in file:\n  %s",
		strings.Join(multisetDifference(fileLines, servedLines), "\n  "),
		strings.Join(multisetDifference(servedLines, fileLines), "\n  "),
	)
}

func renderPairs(pairs []leafPair) []string {
	lines := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		lines = append(lines, pair.path+" = "+pair.value)
	}

	slices.Sort(lines)

	return lines
}

func multisetDifference(from []string, subtract []string) []string {
	remaining := make(map[string]int, len(subtract))
	for _, line := range subtract {
		remaining[line]++
	}

	var difference []string

	for _, line := range from {
		if remaining[line] > 0 {
			remaining[line]--

			continue
		}

		difference = append(difference, line)
	}

	return difference
}

const (
	privateRepositoryTimeout = 30 * time.Second
	privateRepositoryMode    = 0o750
	sysrepoSHMDir            = "/dev/shm"

	fixtureInternalIface      = "eninternal0"
	fixtureManagementIface    = "enmgmt0"
	fixtureProviderIface      = "enexample0"
	fixtureProviderName       = "example"
	fixtureInterfaceType      = "iana-if-type:other"
	fixtureSSHPort            = 22
	fixtureForcedDSCP         = 8
	fixtureProbeTimeoutMillis = 2000
	fixtureTableID            = 100
	fixtureFromPriority       = 55
	fixturePingCount          = 3
	fixtureThreshold          = 2
	fixtureIntervalSeconds    = 10
	fixtureOwnedAddress       = "203.0.113.3"
)

func withPrivateRepositoryForTest(
	t *testing.T,
	ctx context.Context,
	log *slog.Logger,
	repository string,
	run func(yangpub.Publisher),
) {
	t.Helper()
	if err := os.MkdirAll(repository, privateRepositoryMode); err != nil {
		t.Fatalf("create repository: %v", err)
	}

	prefix := fmt.Sprintf("mwanruntimetest%d_", os.Getpid())
	t.Setenv("SYSREPO_REPOSITORY_PATH", repository)
	t.Setenv("SYSREPO_SHM_PREFIX", prefix)
	t.Setenv("SR_ENV_RUN_TESTS", "1")
	defer removePrivateRepositorySHM(t, prefix)

	modelsDir := t.TempDir()
	models, err := yangpub.WriteSchema(modelsDir)
	if err != nil {
		t.Fatalf("write the embedded schema: %v", err)
	}

	reader, err := yangpub.New(log)
	if err != nil {
		t.Fatalf("reader connection: %v", err)
	}

	defer func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close reader: %v", err)
		}
	}()

	if _, err := reader.InstallModules(ctx, models, modelsDir); err != nil {
		t.Fatalf("install models: %v", err)
	}

	run(reader)
}

func removePrivateRepositorySHM(t *testing.T, prefix string) {
	t.Helper()
	segments, err := filepath.Glob(filepath.Join(sysrepoSHMDir, prefix+"*"))
	if err != nil {
		t.Errorf("list shared memory: %v", err)

		return
	}

	for _, segment := range segments {
		if err := os.Remove(segment); err != nil {
			t.Errorf("remove shared memory %s: %v", segment, err)
		}
	}
}

func testGatewayFixture() wanconfig.Gateway {
	var firewallConfig firewall.Config
	firewallConfig.Enabled = true
	firewallConfig.InternalInterfaces = []string{fixtureInternalIface}
	firewallConfig.InternalNetworksIPv4 = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/29")}
	firewallConfig.ManagementInterface = fixtureManagementIface
	firewallConfig.ManagementServices = []firewall.Service{
		{Protocol: "tcp", Port: fixtureSSHPort, Sources: nil},
	}
	firewallConfig.KnownInterfaces = []string{
		fixtureInternalIface,
		fixtureManagementIface,
		fixtureProviderIface,
	}
	firewallConfig.Providers = []firewall.Provider{
		{
			Interface:      fixtureProviderIface,
			Mark:           1,
			ForcedDSCP:     fixtureForcedDSCP,
			MasqueradeIPv4: true,
		},
	}
	firewallConfig.Paths = []firewall.ForwardingPath{
		{
			InternalInterface: fixtureInternalIface,
			ExternalInterface: fixtureProviderIface,
			IPv4:              true,
			IPv6:              true,
		},
	}

	return wanconfig.Gateway{
		Connections: []interfaceintent.Connection{
			{
				ID:    connectionid.ID(fixtureInternalIface),
				Name:  fixtureInternalIface,
				Type:  fixtureInterfaceType,
				Roles: interfaceintent.RoleInternal,
				Owner: interfaceintent.OwnerExternal,
			},
			{
				ID:    connectionid.ID(fixtureManagementIface),
				Name:  fixtureManagementIface,
				Type:  fixtureInterfaceType,
				Roles: interfaceintent.RoleManagement,
				Owner: interfaceintent.OwnerExternal,
			},
			{
				ID:    connectionid.ID(fixtureProviderName),
				Name:  fixtureProviderIface,
				Type:  fixtureInterfaceType,
				Roles: interfaceintent.RoleProvider,
				Owner: interfaceintent.OwnerExternal,
			},
		},
		InternalInterfaces: []string{fixtureInternalIface},
		Firewall:           firewallConfig,
		HashMode:           "random",
		Group: wanconfig.GroupSettings{
			ReservedTables:     []uint32{400},
			InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/29")},
			ProbeTimeoutMillis: fixtureProbeTimeoutMillis,
		},
		Members: []wanconfig.Member{
			{
				Name:         fixtureProviderName,
				ProviderName: fixtureProviderName,
				Iface:        fixtureProviderIface,
				Tier:         0,
				Weight:       1,
				ProbePolicy:  fixtureProviderName,
				TranslationV6: &config.IPv6Translation{
					Mode: config.TranslationNPTv6,
					NPT: &config.NPTv6Translation{
						InternalPrefix: netip.MustParsePrefix("3d06:bad:b01:210::/60"),
						ExternalSource: config.PrefixDelegated,
						ExpectedPrefix: netip.MustParsePrefix("2001:db8:a::/60"),
					},
				},
				TranslationIDV4: wanconfig.TranslationInstanceID(fixtureProviderName, "ipv4"),
				TranslationIDV6: wanconfig.TranslationInstanceID(fixtureProviderName, "ipv6"),
				TableID:         fixtureTableID,
				FwMark:          1,
				FwMarkPrio:      fixtureTableID,
				FromPrio:        fixtureFromPriority,
				ForcedDSCP:      fixtureForcedDSCP,
				TranslationV4: &config.IPv4Translation{
					Mode: config.TranslationNAPT44,
					StaticMappings: []config.StaticMapping{
						{
							External: netip.MustParseAddr(fixtureOwnedAddress),
							Internal: netip.MustParseAddr("192.0.2.3"),
						},
					},
				},
				Health: &wanconfig.ProbeSettings{
					Enabled:              true,
					PingCount:            new(uint8(fixturePingCount)),
					SuccessThreshold:     new(uint8(fixtureThreshold)),
					FailureThreshold:     new(uint8(fixtureThreshold)),
					RecoveryThreshold:    new(uint8(fixtureThreshold)),
					CheckIntervalSeconds: new(uint32(fixtureIntervalSeconds)),
					TargetsV4:            []netip.Addr{netip.MustParseAddr("192.0.2.10")},
					TargetsV6:            []netip.Addr{netip.MustParseAddr("2001:db8:53::1")},
					HTTPURLs:             []string{"https://example.test/ip"},
				},
			},
		},
	}
}

func testStoreFixture() *wanstate.Store {
	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{
		fixtureProviderName: {
			Verdict:   wanstate.HealthHealthy,
			V4:        wanstate.ProbePass,
			V4Verdict: wanstate.HealthHealthy,
			V6:        wanstate.ProbePass,
			V6Verdict: wanstate.HealthHealthy,
		},
	})
	store.SetRouting(
		0,
		map[string]wanstate.MemberRouting{
			fixtureProviderName: {
				Carrying:         true,
				SelectionEnabled: true,
				OwnedAddresses:   []netip.Addr{netip.MustParseAddr(fixtureOwnedAddress)},
			},
		},
	)
	store.SetTranslation(map[string]wanstate.MemberTranslation{
		fixtureProviderName: {
			V4: wanstate.FamilyTranslation{
				Mode:  string(config.TranslationNAPT44),
				Ready: true,
			},
			V6: wanstate.FamilyTranslation{
				Mode:           string(config.TranslationNPTv6),
				Ready:          true,
				InternalPrefix: netip.MustParsePrefix("3d06:bad:b01:210::/60"),
				ExternalPrefix: netip.MustParsePrefix("2001:db8:b::/60"),
			},
		},
	})
	store.SetIntendedRuleset(
		"chain prerouting:\n" +
			"  iif \"enexample0\" ip6 daddr 2001:db8:a::/60 " +
			"dnat prefix to 3d06:bad:b01:210::/60\n" +
			"chain postrouting:\n",
	)

	return store
}

func TestIfMgrStdoutHonorsDebugSetting(t *testing.T) {
	const message = "test debug record"

	cases := []struct {
		name        string
		flagDebug   bool
		configDebug bool
		wantStdout  bool
	}{
		{name: "debug off", flagDebug: false, configDebug: false, wantStdout: false},
		{name: "debug flag", flagDebug: true, configDebug: false, wantStdout: true},
		{name: "debug config", flagDebug: false, configDebug: true, wantStdout: true},
	}
	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				var cfg config.Config
				cfg.Daemon.Debug = test.configDebug
				cfg.Daemon.JSONLogFile = filepath.Join(t.TempDir(), "mwan-daemon.json")
				var stdout bytes.Buffer
				logger, closer := buildDaemonLogger(&cfg, test.flagDebug, true, &stdout)
				logger.Debug(message)
				if err := closer.Close(); err != nil {
					t.Fatalf("close logger: %v", err)
				}

				if got := bytes.Contains(stdout.Bytes(), []byte(message)); got != test.wantStdout {
					t.Errorf(
						"stdout contains the debug record = %t, want %t: %s",
						got,
						test.wantStdout,
						stdout.String(),
					)
				}

				records, err := os.ReadFile(cfg.Daemon.JSONLogFile)
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.Contains(records, []byte(message)) {
					t.Errorf("JSON log omitted the debug record: %s", records)
				}
			},
		)
	}
}

func TestDaemonLoggerHonorsJSONFormat(t *testing.T) {
	t.Parallel()

	t.Run(
		"text mode writes key=value log lines",
		func(t *testing.T) {
			t.Parallel()

			var cfg config.Config
			var stdout bytes.Buffer
			logger, closer := buildDaemonLogger(&cfg, false, false, &stdout)
			logger.Info("hello-text")
			if err := closer.Close(); err != nil {
				t.Fatalf("close logger: %v", err)
			}

			if !strings.Contains(stdout.String(), "msg=hello-text") {
				t.Fatalf("text log stdout = %q, want msg=hello-text", stdout.String())
			}
		},
	)

	t.Run(
		"json mode writes valid json log lines",
		func(t *testing.T) {
			t.Parallel()

			var cfg config.Config
			var stdout bytes.Buffer
			logger, closer := buildDaemonLogger(&cfg, false, true, &stdout)
			logger.Info("hello-json")
			if err := closer.Close(); err != nil {
				t.Fatalf("close logger: %v", err)
			}

			lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
			if len(lines) == 0 {
				t.Fatal("json log stdout is empty")
			}

			for _, line := range lines {
				var decoded map[string]any
				if err := json.Unmarshal([]byte(line), &decoded); err != nil {
					t.Fatalf("invalid json log line %q: %v", line, err)
				}
			}

			if !strings.Contains(stdout.String(), `"msg":"hello-json"`) {
				t.Fatalf("json log stdout = %q, want hello-json message", stdout.String())
			}
		},
	)

	t.Run(
		"run defaults to json logs and switches to text only on explicit --output text",
		func(t *testing.T) {
			t.Parallel()

			cases := []struct {
				name         string
				args         []string
				wantTextLogs bool
			}{
				{name: "default no flags", args: []string{"run"}, wantTextLogs: false},
				{name: "explicit --json", args: []string{"--json", "run"}, wantTextLogs: false},
				{
					name:         "explicit --output json",
					args:         []string{"--output", "json", "run"},
					wantTextLogs: false,
				},
				{
					name:         "explicit --output text before subcommand",
					args:         []string{"--output", "text", "run"},
					wantTextLogs: true,
				},
				{
					name:         "explicit --output text after subcommand",
					args:         []string{"run", "--output", "text"},
					wantTextLogs: true,
				},
			}

			for _, tc := range cases {
				t.Run(
					tc.name,
					func(t *testing.T) {
						t.Parallel()

						started := false
						root := newRootCommand(&started, func(string) {})
						var runCmd *cobra.Command

						for _, child := range root.Commands() {
							if child.Name() == "run" {
								runCmd = child

								break
							}
						}

						if runCmd == nil {
							t.Fatal("run command not found")
						}

						var gotTextLogs bool
						runCmd.RunE = func(current *cobra.Command, _ []string) error {
							format, err := present.ResolveFormat(current)
							if err != nil {
								return err
							}

							gotTextLogs = runUsesTextLogs(current, format)

							return nil
						}

						root.SetArgs(tc.args)
						if err := root.Execute(); err != nil {
							t.Fatalf("Execute(%v): %v", tc.args, err)
						}

						if gotTextLogs != tc.wantTextLogs {
							t.Fatalf(
								"runUsesTextLogs(%v) = %t, want %t",
								tc.args,
								gotTextLogs,
								tc.wantTextLogs,
							)
						}
					},
				)
			}
		},
	)
}

func CommandPathsForTest() [][]string {
	started := false
	root := newRootCommand(&started, func(string) {})
	var paths [][]string
	var collect func(*cobra.Command, []string)
	collect = func(command *cobra.Command, path []string) {
		paths = append(paths, path)

		for _, child := range command.Commands() {
			collect(child, append(slices.Clone(path), child.Name()))
		}
	}
	collect(root, nil)

	return paths
}
