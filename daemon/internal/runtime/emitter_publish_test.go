package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/health"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt"
	"goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/networkload"
)

func wanconfigTestConnections() []interfaceintent.Connection {
	connection := func(name string, id connectionid.ID, roles interfaceintent.Role) interfaceintent.Connection {
		return interfaceintent.Connection{
			ID:         id,
			Name:       name,
			Type:       "iana-if-type:other",
			Enabled:    nil,
			Roles:      roles,
			Owner:      interfaceintent.OwnerExternal,
			Link:       nil,
			IPv4:       nil,
			IPv6:       nil,
			LeaseStore: "",
			Networkd:   nil,
		}
	}

	return []interfaceintent.Connection{
		connection("eninternal0", connectionid.ID("eninternal0"), interfaceintent.RoleInternal),
		connection("enatt0.3242", connectionid.ID("att"), interfaceintent.RoleProvider),
		connection("enmbrains0", connectionid.ID("monkeybrains"), interfaceintent.RoleProvider),
		connection("enwebpass0", connectionid.ID("webpass"), interfaceintent.RoleProvider),
	}
}

func wanconfigTestModuleConfigs() controller.ModuleConfigSet {
	wans := []wanroutes.WAN{
		{
			WANRef:        controller.WANRef{Name: "att", Iface: "enatt0.3242"},
			TableID:       100,
			FwMark:        1,
			FwMarkPrio:    10,
			FromPrio:      20,
			TranslationV6: testNPTPolicy("2001:db8:a::/60"),
			V4Source:      "",
			Tier:          0,
			Weight:        1,
		},
		{
			WANRef:        controller.WANRef{Name: "monkeybrains", Iface: "enmbrains0"},
			TableID:       300,
			FwMark:        3,
			FwMarkPrio:    12,
			FromPrio:      22,
			TranslationV6: testNPTPolicy(""),
			V4Source:      "",
			Tier:          1,
			Weight:        1,
		},
		{
			WANRef:        controller.WANRef{Name: "webpass", Iface: "enwebpass0"},
			TableID:       200,
			FwMark:        2,
			FwMarkPrio:    11,
			FromPrio:      21,
			TranslationV6: testNPTPolicy("2001:db8:b::/60"),
			V4Source:      "192.0.2.2",
			Tier:          0,
			Weight:        2,
		},
	}
	routesCfg := wanroutes.Config{
		InternalInterfaces: []string{"eninternal0"},
		InternalNetworksV4: []string{"192.0.2.0/29"},
		HealthStateFile:    "/run/health",
		WANs:               wans,
	}
	healthCfg := health.Config{}
	healthCfg.Timeout = 2 * time.Second

	for _, wan := range wans {
		probedWAN := health.WAN{}
		probedWAN.WANRef = wan.WANRef
		healthCfg.WANs = append(healthCfg.WANs, probedWAN)
	}

	nptCfg := npt.Config{
		WANs: []npt.WAN{},
	}

	return controller.ModuleConfigSet{
		"wan.routes": routesCfg,
		"npt":        nptCfg,
		"health":     healthCfg,
	}
}

func TestGatewayFromModuleConfigs_ProjectsTheWANRole(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{}
	cfg.Daemon.Connections = wanconfigTestConnections()
	cfg.Daemon.HashMode = "source"
	cfg.Daemon.ReservedTables = []int{400}

	gateway, ok, err := gatewayFromModuleConfigs(cfg, wanconfigTestModuleConfigs())
	if err != nil {
		t.Fatalf("gatewayFromModuleConfigs: %v", err)
	}

	if !ok {
		t.Fatal("ok = false, want a gateway")
	}

	if !reflect.DeepEqual(gateway.InternalInterfaces, []string{"eninternal0"}) {
		t.Fatalf("InternalIface = %q", gateway.InternalInterfaces)
	}

	if gateway.HashMode != "source" {
		t.Fatalf("HashMode = %q, want source", gateway.HashMode)
	}

	wantGroup := wanconfig.GroupSettings{
		ReservedTables:     []uint32{400},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/29")},
		ProbeTimeoutMillis: 2000,
	}
	if !reflect.DeepEqual(gateway.Group, wantGroup) {
		t.Fatalf("group = %+v, want %+v", gateway.Group, wantGroup)
	}

	want := []wanconfig.Member{
		{
			Name:         "att",
			ProviderName: "att",
			Iface:        "enatt0.3242",
			Tier:         0,
			Weight:       1,
			ProbePolicy:  "att",
			TableID:      100,
			FwMark:       1,
			FwMarkPrio:   10,
			FromPrio:     20,
		},
		{
			Name:         "monkeybrains",
			ProviderName: "monkeybrains",
			Iface:        "enmbrains0",
			Tier:         1,
			Weight:       1,
			ProbePolicy:  "monkeybrains",
			TableID:      300,
			FwMark:       3,
			FwMarkPrio:   12,
			FromPrio:     22,
		},
		{
			Name:         "webpass",
			ProviderName: "webpass",
			Iface:        "enwebpass0",
			Tier:         0,
			Weight:       2,
			ProbePolicy:  "webpass",
			TableID:      200,
			FwMark:       2,
			FwMarkPrio:   11,
			FromPrio:     21,
			V4Source:     "192.0.2.2",
		},
	}
	for i := range want {
		want[i].TranslationIDV4 = wanconfig.TranslationInstanceID(want[i].Name, "ipv4")
		want[i].TranslationIDV6 = wanconfig.TranslationInstanceID(want[i].Name, "ipv6")
	}

	if !reflect.DeepEqual(gateway.Members, want) {
		t.Fatalf("members = %+v, want %+v", gateway.Members, want)
	}

	// Pass the projection directly to the tree builder.
	if _, err := wanconfig.ConfigItems(gateway); err != nil {
		t.Fatalf("ConfigItems on the projected gateway: %v", err)
	}
}

func TestGatewayFromModuleConfigs_CarriesWhatOnlyTheLoadedConfigHolds(t *testing.T) {
	t.Parallel()
	mappings := []config.StaticMapping{
		{
			External: netip.MustParseAddr("198.51.100.2"),
			Internal: netip.MustParseAddr("10.250.250.2"),
		},
		{
			External: netip.MustParseAddr("198.51.100.3"),
			Internal: netip.MustParseAddr("10.250.250.3"),
		},
	}
	cfg := &config.Config{}
	cfg.Daemon.Connections = wanconfigTestConnections()
	cfg.Daemon.WAN = map[string]config.DaemonWANEntry{
		"att": {
			ForcedDSCP: 8,
			TranslationV4: &config.IPv4Translation{
				Mode:           config.TranslationNAPT44,
				StaticMappings: mappings,
			},
		},
	}
	cfg.Daemon.Modules.Health = &config.DaemonHealthSection{
		WAN: map[string]config.DaemonHealthWANSection{
			"att": {
				Enabled:              true,
				PingCount:            new(3),
				SuccessThreshold:     new(2),
				CheckIntervalSeconds: new(10),
				FailureThreshold:     new(2),
				RecoveryThreshold:    new(2),
				TargetsV4:            []string{"192.0.2.10"},
				TargetsV6:            []string{"2001:db8:53::1"},
				HTTPURLs:             []string{"https://example.test/ip"},
			},
			"monkeybrains": {Enabled: false, PingCount: new(4), CheckIntervalSeconds: new(0)},
		},
	}

	gateway, ok, err := gatewayFromModuleConfigs(cfg, wanconfigTestModuleConfigs())
	if err != nil || !ok {
		t.Fatalf("gatewayFromModuleConfigs: ok=%v err=%v", ok, err)
	}

	byName := map[string]wanconfig.Member{}

	for _, member := range gateway.Members {
		byName[member.Name] = member
	}

	att := byName["att"]
	if att.ForcedDSCP != 8 {
		t.Fatalf("att forced DSCP = %d, want 8", att.ForcedDSCP)
	}

	wantMappings := []config.StaticMapping{
		{
			External: netip.MustParseAddr("198.51.100.2"),
			Internal: netip.MustParseAddr("10.250.250.2"),
		},
		{
			External: netip.MustParseAddr("198.51.100.3"),
			Internal: netip.MustParseAddr("10.250.250.3"),
		},
	}
	if !reflect.DeepEqual(att.TranslationV4.StaticMappings, wantMappings) {
		t.Fatalf(
			"att static mappings = %+v, want %+v in configuration order",
			att.TranslationV4.StaticMappings,
			wantMappings,
		)
	}

	wantAttProbe := &wanconfig.ProbeSettings{
		Enabled:              true,
		PingCount:            new(uint8(3)),
		SuccessThreshold:     new(uint8(2)),
		FailureThreshold:     new(uint8(2)),
		RecoveryThreshold:    new(uint8(2)),
		CheckIntervalSeconds: new(uint32(10)),
		TargetsV4:            []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		TargetsV6:            []netip.Addr{netip.MustParseAddr("2001:db8:53::1")},
		HTTPURLs:             []string{"https://example.test/ip"},
	}
	if !reflect.DeepEqual(att.Health, wantAttProbe) {
		t.Fatalf("att probe = %+v, want %+v", att.Health, wantAttProbe)
	}

	// Expect empty target lists. The projection allocates each list.
	wantDisabledProbe := &wanconfig.ProbeSettings{
		Enabled:              false,
		PingCount:            new(uint8(4)),
		SuccessThreshold:     nil,
		FailureThreshold:     nil,
		RecoveryThreshold:    nil,
		CheckIntervalSeconds: new(uint32(0)),
		TargetsV4:            []netip.Addr{},
		TargetsV6:            []netip.Addr{},
		HTTPURLs:             nil,
	}
	if disabled := byName["monkeybrains"].Health; !reflect.DeepEqual(disabled, wantDisabledProbe) {
		t.Fatalf("monkeybrains probe = %+v, want exactly %+v", disabled, wantDisabledProbe)
	}

	webpass := byName["webpass"]
	if webpass.Health != nil || webpass.ForcedDSCP != 0 || webpass.TranslationV4 != nil {
		t.Fatalf("webpass = %+v, want no probe, no forced DSCP, and no static mappings", webpass)
	}

	if _, err := wanconfig.ConfigItems(gateway); err != nil {
		t.Fatalf("ConfigItems on the projected gateway: %v", err)
	}
}

func TestGatewayFromModuleConfigs_QuietOutsideTheWANRole(t *testing.T) {
	t.Parallel()
	_, ok, err := gatewayFromModuleConfigs(
		nil,
		controller.ModuleConfigSet{},
	)
	if err != nil {
		t.Fatalf("gatewayFromModuleConfigs: %v", err)
	}

	if ok {
		t.Fatal("ok = true, want no gateway")
	}
}

func TestGatewayFromModuleConfigs_UnprobedMemberHasNoPolicy(t *testing.T) {
	t.Parallel()
	configs := wanconfigTestModuleConfigs()
	configs["health"] = health.Config{}

	gateway, ok, err := gatewayFromModuleConfigs(nil, configs)
	if err != nil || !ok {
		t.Fatalf("gatewayFromModuleConfigs: ok=%v err=%v", ok, err)
	}

	for _, member := range gateway.Members {
		if member.ProbePolicy != "" {
			t.Fatalf("member %s ProbePolicy = %q, want empty", member.Name, member.ProbePolicy)
		}
	}
}

func TestGatewayFromModuleConfigs_RejectsAnUnparsableNetworkValue(t *testing.T) {
	t.Parallel()

	cases := map[string]func(cfg *config.Config, configs controller.ModuleConfigSet){
		"internal IPv4 network": func(_ *config.Config, configs controller.ModuleConfigSet) {
			routesCfg, _ := configs["wan.routes"].(wanroutes.Config)
			routesCfg.InternalNetworksV4 = []string{"not-a-prefix"}
			configs["wan.routes"] = routesCfg
		},
		"disabled probe target": func(cfg *config.Config, _ controller.ModuleConfigSet) {
			cfg.Daemon.Modules.Health = &config.DaemonHealthSection{
				WAN: map[string]config.DaemonHealthWANSection{
					"att": {Enabled: false, TargetsV4: []string{"not-an-address"}},
				},
			}
		},
	}
	for name, breakValue := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				cfg := &config.Config{}
				configs := wanconfigTestModuleConfigs()
				breakValue(cfg, configs)

				if _, _, err := gatewayFromModuleConfigs(cfg, configs); err == nil {
					t.Fatal("err = nil, want a parse error")
				}
			},
		)
	}

	if _, _, err := gatewayFromModuleConfigs(
		&config.Config{},
		wanconfigTestModuleConfigs(),
	); err != nil {
		t.Fatalf("the unbroken fixture every case starts from is rejected: %v", err)
	}
}

func testNPTPolicy(external string) *config.IPv6Translation {
	if external == "" {
		return nil
	}

	return &config.IPv6Translation{
		Mode: config.TranslationNPTv6,
		NPT: &config.NPTv6Translation{
			InternalPrefix: netip.MustParsePrefix("3d06:bad:b01::/60"),
			ExternalSource: config.PrefixDelegated,
			ExpectedPrefix: netip.MustParsePrefix(external),
		},
	}
}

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
	moduleConfigs, err := buildDaemonModuleConfigs(cfg.Daemon, "wan")
	if err != nil {
		t.Fatalf("build wan module configs: %v", err)
	}

	gateway, ok, err := gatewayFromModuleConfigs(&cfg, moduleConfigs)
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

func withPrivateRepositoryForTest(
	t *testing.T,
	ctx context.Context,
	log *slog.Logger,
	flags checks.SelftestOptions,
	run func(yangpub.Publisher),
) {
	t.Helper()
	if err := checks.WithPrivateRepository(ctx, log, flags, run); err != nil {
		t.Fatal(err)
	}
}

func selftestModelsDir(t *testing.T) string {
	t.Helper()
	modelsDir := t.TempDir()
	if _, err := yangpub.WriteSchema(modelsDir); err != nil {
		t.Fatalf("write the embedded schema: %v", err)
	}

	return modelsDir
}
