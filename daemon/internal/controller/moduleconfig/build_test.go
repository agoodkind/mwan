package moduleconfig

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	health "goodkind.io/mwan/daemon/internal/controller/modules/health"
	npt "goodkind.io/mwan/daemon/internal/controller/modules/npt"
	steering "goodkind.io/mwan/daemon/internal/controller/modules/steering"
	wanroutes "goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	"goodkind.io/mwan/daemon/networkjson"
)

// sharedWANForTest supplies providers and shared network settings to builder tests.
func sharedWANForTest() config.DaemonSection {
	return config.DaemonSection{
		WAN: map[string]config.DaemonWANEntry{
			"att": {
				Iface:         "att0",
				TableID:       100,
				FwMark:        1,
				FwMarkPrio:    100,
				FromPrio:      55,
				TranslationV6: testNPTPolicy("3d06:bad:b01:1100::/56"),
				V4Source:      "",
				Tier:          0,
				Weight:        1,
			},
			"webpass": {
				Iface:         "webpass0",
				TableID:       200,
				FwMark:        2,
				FwMarkPrio:    200,
				FromPrio:      56,
				TranslationV6: testNPTPolicy("3d06:bad:b01:2200::/56"),
				V4Source:      "203.0.113.2",
				Tier:          1,
				Weight:        3,
				TranslationV4: &config.IPv4Translation{
					Mode: config.TranslationNAPT44,
					StaticMappings: []config.StaticMapping{
						{
							External: netip.MustParseAddr("203.0.113.2"),
							Internal: netip.MustParseAddr("192.0.2.2"),
						},
						{
							External: netip.MustParseAddr("203.0.113.3"),
							Internal: netip.MustParseAddr("192.0.2.3"),
						},
					},
				},
			},
		},
	}
}

func daemonForTest(mods config.DaemonModulesSection) config.DaemonSection {
	s := sharedWANForTest()
	s.Modules = mods

	return s
}

func TestBuildWANRefs(t *testing.T) {
	t.Parallel()

	got := WANRefs(sharedWANForTest())

	want := WANInputs{
		WANs: []sharedWAN{
			{
				WANRef:        controller.WANRef{ID: "att", Name: "att", Iface: "att0"},
				TableID:       100,
				FwMark:        1,
				FwMarkPrio:    100,
				FromPrio:      55,
				TranslationV6: testNPTPolicy("3d06:bad:b01:1100::/56"),
				Tier:          0,
				Weight:        1,
			},
			{
				WANRef:        controller.WANRef{ID: "webpass", Name: "webpass", Iface: "webpass0"},
				TableID:       200,
				FwMark:        2,
				FwMarkPrio:    200,
				FromPrio:      56,
				TranslationV6: testNPTPolicy("3d06:bad:b01:2200::/56"),
				V4Source:      "203.0.113.2",
				Tier:          1,
				Weight:        3,
				TranslationV4: &config.IPv4Translation{
					Mode: config.TranslationNAPT44,
					StaticMappings: []config.StaticMapping{
						{
							External: netip.MustParseAddr("203.0.113.2"),
							Internal: netip.MustParseAddr("192.0.2.2"),
						},
						{
							External: netip.MustParseAddr("203.0.113.3"),
							Internal: netip.MustParseAddr("192.0.2.3"),
						},
					},
				},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buildWANRefs mismatch\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestBuildWANRoutesConfig(t *testing.T) {
	t.Parallel()

	shared := WANRefs(sharedWANForTest())

	cfg, err := buildWANRoutesConfig(
		shared,
		&config.DaemonWANRoutesSection{
			InternalInterfaces: []string{"vmbr250"},
			InternalNetworksV4: []string{"10.250.250.0/29"},
			HealthStateFile:    "/var/run/mwan-health.state",
		},
	)
	if err != nil {
		t.Fatalf("buildWANRoutesConfig returned error: %v", err)
	}

	// WAN route configuration reads provider routing data from the shared WAN map.
	want := wanroutes.Config{
		InternalInterfaces: []string{"vmbr250"},
		InternalNetworksV4: []string{"10.250.250.0/29"},
		HealthStateFile:    "/var/run/mwan-health.state",
		WANs: []wanroutes.WAN{
			{
				WANRef:        controller.WANRef{ID: "att", Name: "att", Iface: "att0"},
				TableID:       100,
				FwMark:        1,
				FwMarkPrio:    100,
				FromPrio:      55,
				TranslationV6: testNPTPolicy("3d06:bad:b01:1100::/56"),
				Tier:          0,
				Weight:        1,
			},
			{
				WANRef: controller.WANRef{
					ID:    "webpass",
					Name:  "webpass",
					Iface: "webpass0",
				},
				TableID:       200,
				FwMark:        2,
				FwMarkPrio:    200,
				FromPrio:      56,
				TranslationV6: testNPTPolicy("3d06:bad:b01:2200::/56"),
				V4Source:      "203.0.113.2",
				Tier:          1,
				Weight:        3,
				TranslationV4: &config.IPv4Translation{
					Mode: config.TranslationNAPT44,
					StaticMappings: []config.StaticMapping{
						{
							External: netip.MustParseAddr("203.0.113.2"),
							Internal: netip.MustParseAddr("192.0.2.2"),
						},
						{
							External: netip.MustParseAddr("203.0.113.3"),
							Internal: netip.MustParseAddr("192.0.2.3"),
						},
					},
				},
				MappedExternals: []netip.Addr{
					netip.MustParseAddr("203.0.113.2"),
					netip.MustParseAddr("203.0.113.3"),
				},
			},
		},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("buildWANRoutesConfig mismatch\ngot:  %#v\nwant: %#v", cfg, want)
	}
}

func TestBuildWANRoutesConfigNilSection(t *testing.T) {
	t.Parallel()

	cfg, err := buildWANRoutesConfig(WANRefs(sharedWANForTest()), nil)
	if err != nil {
		t.Fatalf("buildWANRoutesConfig returned error: %v", err)
	}

	want := wanroutes.Config{}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("buildWANRoutesConfig nil = %#v, want %#v", cfg, want)
	}
}

func TestBuildDaemonModuleConfigsUnknownRole(t *testing.T) {
	t.Parallel()

	if _, err := Build(config.DaemonSection{}, "bogus", nil); err == nil {
		t.Fatal("Build with an unknown role must error")
	}
}

func TestBuildHealthConfig(t *testing.T) {
	t.Parallel()

	shared := WANRefs(sharedWANForTest())
	cfg, err := HealthConfig(
		shared,
		&config.DaemonHealthSection{
			StateFile:          "/run/health",
			ProbeTimeoutMillis: 3000,
			WAN: map[string]config.DaemonHealthWANSection{
				"att": {
					Enabled:              true,
					PingCount:            new(4),
					SuccessThreshold:     new(2),
					CheckIntervalSeconds: new(15),
					FailureThreshold:     new(3),
					RecoveryThreshold:    new(4),
					TargetsV4:            []string{"192.0.2.1", "192.0.2.2"},
					TargetsV6:            []string{"2001:db8::1", "2001:db8::2"},
					HTTPURLs:             []string{"https://example.com/health"},
				},
				"webpass": {
					Enabled:              true,
					PingCount:            new(5),
					SuccessThreshold:     new(1),
					CheckIntervalSeconds: new(30),
					FailureThreshold:     new(5),
					RecoveryThreshold:    new(3),
					TargetsV4:            []string{"198.51.100.1", "198.51.100.2"},
					TargetsV6:            []string{"2001:db8:1::1", "2001:db8:1::2"},
					HTTPURLs:             []string{"https://example.net/health"},
				},
			},
		},
	)
	if err != nil {
		t.Fatalf("buildHealthConfig returned error: %v", err)
	}

	want := health.Config{
		StateFile:         "/run/health",
		TargetsV4:         nil,
		TargetsV6:         nil,
		HTTPURLs:          nil,
		Timeout:           3 * time.Second,
		Interval:          15 * time.Second,
		PingCount:         0,
		SuccessThreshold:  0,
		FailureThreshold:  0,
		RecoveryThreshold: 0,
		WANs: []health.WAN{
			{
				WANRef: controller.WANRef{ID: "att", Name: "att", Iface: "att0"},
				Tier:   0,
				TargetsV4: []netip.Addr{
					netip.MustParseAddr("192.0.2.1"),
					netip.MustParseAddr("192.0.2.2"),
				},
				TargetsV6: []netip.Addr{
					netip.MustParseAddr("2001:db8::1"),
					netip.MustParseAddr("2001:db8::2"),
				},
				HTTPURLs:          []string{"https://example.com/health"},
				PingCount:         4,
				SuccessThreshold:  2,
				FailureThreshold:  3,
				RecoveryThreshold: 4,
				CheckInterval:     15 * time.Second,
			},
			{
				WANRef: controller.WANRef{
					ID:    "webpass",
					Name:  "webpass",
					Iface: "webpass0",
				},
				Tier: 1,
				TargetsV4: []netip.Addr{
					netip.MustParseAddr("198.51.100.1"),
					netip.MustParseAddr("198.51.100.2"),
				},
				TargetsV6: []netip.Addr{
					netip.MustParseAddr("2001:db8:1::1"),
					netip.MustParseAddr("2001:db8:1::2"),
				},
				HTTPURLs:          []string{"https://example.net/health"},
				PingCount:         5,
				SuccessThreshold:  1,
				FailureThreshold:  5,
				RecoveryThreshold: 3,
				CheckInterval:     30 * time.Second,
			},
		},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("buildHealthConfig mismatch\ngot:  %#v\nwant: %#v", cfg, want)
	}
}

// enabledHealthWANSection returns settings that pass HealthConfig validation.
func enabledHealthWANSection(intervalSeconds int) config.DaemonHealthWANSection {
	return config.DaemonHealthWANSection{
		Enabled:              true,
		PingCount:            new(3),
		SuccessThreshold:     new(2),
		CheckIntervalSeconds: new(intervalSeconds),
		FailureThreshold:     new(2),
		RecoveryThreshold:    new(2),
		TargetsV4:            []string{"1.1.1.1", "8.8.8.8"},
		TargetsV6:            []string{"2606:4700:4700::1111", "2001:4860:4860::8888"},
		HTTPURLs:             []string{"https://ifconfig.co/ip"},
	}
}

func TestBuildHealthConfigSkipsDisabledAndAbsentWANs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		wan      map[string]config.DaemonHealthWANSection
		wantName string
	}{
		{
			name: "disabled WAN",
			wan: map[string]config.DaemonHealthWANSection{
				"att":     {Enabled: false, CheckIntervalSeconds: new(10)},
				"webpass": enabledHealthWANSection(30),
			},
			wantName: "webpass",
		},
		{
			name: "absent WAN",
			wan: map[string]config.DaemonHealthWANSection{
				"att": enabledHealthWANSection(10),
			},
			wantName: "att",
		},
	}
	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()

				cfg, err := HealthConfig(
					WANRefs(sharedWANForTest()),
					&config.DaemonHealthSection{WAN: test.wan},
				)
				if err != nil {
					t.Fatalf("buildHealthConfig returned error: %v", err)
				}

				if len(cfg.WANs) != 1 {
					t.Fatalf("WAN count = %d, want 1", len(cfg.WANs))
				}

				if cfg.WANs[0].Name != test.wantName {
					t.Fatalf("included WAN = %q, want %q", cfg.WANs[0].Name, test.wantName)
				}
			},
		)
	}
}

func TestBuildHealthConfigRejectsUnderspecifiedEnabledWAN(t *testing.T) {
	t.Parallel()

	base := enabledHealthWANSection(10)

	tests := []struct {
		name    string
		mutate  func(s config.DaemonHealthWANSection) config.DaemonHealthWANSection
		wantSub string
	}{
		{
			name: "zero ping_count",
			mutate: func(s config.DaemonHealthWANSection) config.DaemonHealthWANSection {
				s.PingCount = new(0)

				return s
			},
			wantSub: "health/ping-count",
		},
		{
			name: "zero success_threshold",
			mutate: func(s config.DaemonHealthWANSection) config.DaemonHealthWANSection {
				s.SuccessThreshold = new(0)

				return s
			},
			wantSub: "health/success-threshold",
		},
		{
			name: "no targets in either family",
			mutate: func(s config.DaemonHealthWANSection) config.DaemonHealthWANSection {
				s.TargetsV4 = nil
				s.TargetsV6 = nil

				return s
			},
			wantSub: "must have at least one targets-v4 or targets-v6 entry",
		},
		{
			name: "success_threshold exceeds targets",
			mutate: func(s config.DaemonHealthWANSection) config.DaemonHealthWANSection {
				s.SuccessThreshold = new(3)

				return s
			},
			wantSub: "exceeds targets-v4",
		},
	}
	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()

				_, err := HealthConfig(
					WANRefs(sharedWANForTest()),
					&config.DaemonHealthSection{
						WAN: map[string]config.DaemonHealthWANSection{
							"att": test.mutate(base),
						},
					},
				)
				if err == nil {
					t.Fatal("buildHealthConfig must reject an under-specified enabled WAN")
				}

				if !strings.Contains(err.Error(), test.wantSub) {
					t.Fatalf("error %q does not mention %q", err, test.wantSub)
				}
			},
		)
	}
}

func TestHealthProviderConfigRequiredInterfaces(t *testing.T) {
	t.Parallel()

	const document = `{
  "ietf-interfaces:interfaces": {
    "interface": [
      {
        "name": "wan0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:connection-id": "uplink-a",
        "goodkind-mwan-steering:link-files": "hand-authored",
        "goodkind-mwan-steering:wan": {
          "name": "provider-a",
          "health": {
            "enabled": true,
            "ping-count": 1,
            "success-threshold": 1,
            "failure-threshold": 1,
            "recovery-threshold": 1,
            "check-interval": 10,
            "targets-v4": ["192.0.2.1"],
            "required-interfaces": ["wan0", "br-wan"]
          }
        }
      }
    ],
    "goodkind-mwan-steering:steering-group": {
      "health": {"probe-timeout": 1000}
    },
    "goodkind-mwan-steering:dataplane": "ovs",
    "goodkind-mwan-steering:ovs": {
      "database-socket": "/run/openvswitch/db.sock",
      "bridge": "br-wan",
      "datapath-type": "system",
      "port": [{"name": "wan0", "type": "system"}]
    }
  }
}`

	decoded, err := networkjson.Decode([]byte(document))
	if err != nil {
		t.Fatalf("networkjson.Decode returned error: %v", err)
	}

	var cfg config.Config
	decoded.Apply(&cfg)

	healthCfg, err := HealthProviderConfig(WANRefs(cfg.Daemon), cfg.Daemon.Modules.Health)
	if err != nil {
		t.Fatalf("HealthProviderConfig returned error: %v", err)
	}

	if len(healthCfg.WANs) != 1 {
		t.Fatalf("WAN count = %d, want 1", len(healthCfg.WANs))
	}

	want := []string{"wan0", "br-wan"}
	if got := healthCfg.WANs[0].RequiredInterfaces; !reflect.DeepEqual(got, want) {
		t.Fatalf("health.WAN.RequiredInterfaces = %v, want %v", got, want)
	}

	invalidCases := []struct {
		name     string
		required []string
		wantSub  string
	}{
		{
			name:     "empty entry",
			required: []string{""},
			wantSub:  "cannot contain an empty interface name",
		},
		{
			name:     "whitespace-only entry",
			required: []string{"wan0", " \t "},
			wantSub:  "cannot contain an empty interface name",
		},
		{
			name:     "duplicate entry",
			required: []string{"wan0", " wan0 "},
			wantSub:  "duplicate interface",
		},
	}

	for _, test := range invalidCases {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()

				section := enabledHealthWANSection(10)
				section.RequiredInterfaces = test.required
				_, err := HealthProviderConfig(
					WANRefs(sharedWANForTest()),
					&config.DaemonHealthSection{
						WAN: map[string]config.DaemonHealthWANSection{"att": section},
					},
				)
				if err == nil {
					t.Fatal("HealthProviderConfig accepted invalid required-interfaces")
				}

				if !strings.Contains(err.Error(), "health/required-interfaces") ||
					!strings.Contains(err.Error(), test.wantSub) {
					t.Fatalf(
						"error %q does not mention health/required-interfaces and %q",
						err,
						test.wantSub,
					)
				}
			},
		)
	}
}

func TestBuildHealthConfigAcceptsSingleFamilyProvider(t *testing.T) {
	t.Parallel()

	section := enabledHealthWANSection(10)
	section.TargetsV6 = []string{}
	cfg, err := HealthConfig(
		WANRefs(sharedWANForTest()),
		&config.DaemonHealthSection{
			WAN: map[string]config.DaemonHealthWANSection{"att": section},
		},
	)
	if err != nil {
		t.Fatalf("HealthConfig rejected an IPv4-only provider: %v", err)
	}

	if len(cfg.WANs) != 1 {
		t.Fatalf("The configuration contains %d WAN entries. The test expects 1.", len(cfg.WANs))
	}

	if cfg.WANs[0].TargetsV6 == nil {
		t.Fatal("The provider configured an empty IPv6 target list, but the module received nil.")
	}

	if len(cfg.WANs[0].TargetsV6) != 0 {
		t.Fatalf("targets-v6 = %v, want empty", cfg.WANs[0].TargetsV6)
	}

	if len(cfg.WANs[0].TargetsV4) != 2 {
		t.Fatalf("targets-v4 count = %d, want 2", len(cfg.WANs[0].TargetsV4))
	}
}

// The health module uses its module-wide IPv6 targets when the provider list is nil.
func TestBuildHealthConfigKeepsAnOmittedTargetFamilyNil(t *testing.T) {
	t.Parallel()

	section := enabledHealthWANSection(10)
	section.TargetsV6 = nil
	cfg, err := HealthConfig(
		WANRefs(sharedWANForTest()),
		&config.DaemonHealthSection{
			WAN: map[string]config.DaemonHealthWANSection{"att": section},
		},
	)
	if err != nil {
		t.Fatalf("buildHealthConfig returned error: %v", err)
	}

	if len(cfg.WANs) != 1 {
		t.Fatalf("WAN count = %d, want 1", len(cfg.WANs))
	}

	if cfg.WANs[0].TargetsV6 != nil {
		t.Fatalf(
			"The provider IPv6 target list must remain nil when omitted, but it is %v. A nil list tells the health module to use the module-wide IPv6 target list.",
			cfg.WANs[0].TargetsV6,
		)
	}
}

func TestBuildHealthConfigNilSection(t *testing.T) {
	t.Parallel()

	cfg, err := HealthConfig(WANRefs(sharedWANForTest()), nil)
	if err != nil {
		t.Fatalf("buildHealthConfig returned error: %v", err)
	}

	if len(cfg.WANs) != 2 {
		t.Fatalf("WAN count = %d, want 2 from the shared list", len(cfg.WANs))
	}
}

func TestBuildDaemonModuleConfigsWANRoleBuildsAll(t *testing.T) {
	t.Parallel()

	modules := config.DaemonModulesSection{
		Health: &config.DaemonHealthSection{},
		WAN: &config.DaemonModulesWANSection{
			Routes: &config.DaemonWANRoutesSection{InternalInterfaces: []string{"enmwanbr0"}},
		},
	}

	set, err := Build(daemonForTest(modules), "wan", kerneldp.New())
	if err != nil {
		t.Fatalf("Build(wan) returned error: %v", err)
	}

	if _, ok := set["wan.routes"]; !ok {
		t.Fatal("wan role must build a wan.routes config")
	}

	healthCfg, ok := set["health"]
	if !ok {
		t.Fatal("wan role must build a health config")
	}

	if _, ok := healthCfg.(health.Config); !ok {
		t.Fatalf("health config type = %T, want health.Config", healthCfg)
	}

	nptCfg, ok := set["npt"]
	if !ok {
		t.Fatal("wan role must build an npt config")
	}

	if _, ok := nptCfg.(npt.Config); !ok {
		t.Fatalf("npt config type = %T, want npt.Config", nptCfg)
	}
}

func TestBuildSteeringConfig(t *testing.T) {
	t.Parallel()

	daemonCfg := sharedWANForTest()
	daemonCfg.HashMode = "source"
	shared := WANRefs(daemonCfg)

	cfg, err := buildSteeringConfig(
		shared,
		daemonCfg,
		&config.DaemonWANRoutesSection{
			InternalInterfaces: []string{"vmbr250"},
			InternalNetworksV4: []string{"10.250.250.0/29"},
			HealthStateFile:    "/var/run/mwan-health.state",
		},
	)
	if err != nil {
		t.Fatalf("buildSteeringConfig returned error: %v", err)
	}

	want := steering.Config{
		InternalInterfaces: []string{"vmbr250"},
		InternalNetworksV4: []string{"10.250.250.0/29"},
		HashMode:           "source",
		HealthStateFile:    "/var/run/mwan-health.state",
		Members: []steering.Member{
			{
				WANRef:        controller.WANRef{ID: "att", Name: "att", Iface: "att0"},
				Mark:          1,
				Tier:          0,
				Weight:        1,
				TranslationV6: daemonCfg.WAN["att"].TranslationV6,
			},
			{
				WANRef:        controller.WANRef{ID: "webpass", Name: "webpass", Iface: "webpass0"},
				Mark:          2,
				Tier:          1,
				Weight:        3,
				TranslationV6: daemonCfg.WAN["webpass"].TranslationV6,
			},
		},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("buildSteeringConfig mismatch\ngot:  %#v\nwant: %#v", cfg, want)
	}
}

func TestBuildDaemonModuleConfigsWANRoleBuildsSteering(t *testing.T) {
	t.Parallel()

	daemonCfg := daemonForTest(config.DaemonModulesSection{
		WAN: &config.DaemonModulesWANSection{
			Routes: &config.DaemonWANRoutesSection{InternalInterfaces: []string{"enmwanbr0"}},
		},
	})
	daemonCfg.HashMode = "random"

	set, err := Build(daemonCfg, "wan", kerneldp.New())
	if err != nil {
		t.Fatalf("Build(wan) returned error: %v", err)
	}

	steeringCfg, isSteering := set["steering"].(steering.Config)
	if !isSteering {
		t.Fatalf("wan role built %T for steering, want steering.Config", set["steering"])
	}

	if steeringCfg.HashMode != "random" {
		t.Fatalf("steering hash mode = %q, want random", steeringCfg.HashMode)
	}

	if len(steeringCfg.Members) != 2 {
		t.Fatalf("steering member count = %d, want 2", len(steeringCfg.Members))
	}
}

func TestNetworkConfigOwnsTheNetworkTree(t *testing.T) {
	t.Parallel()

	const configTOML = `
[daemon]
role = "wan"
internal_prefix = "3d06:bad:b01:999::/60"

[daemon.wan.att]
iface = "stale0"
table_id = 999

[daemon.modules.wan.routes]
internal_iface = "stale0"
internal_net_v4 = "192.0.2.240/29"
health_state_file = "/run/mwan-health.state"

[daemon.modules.health]
state_file = "/run/mwan-health.state"
persist_state_file = "/var/lib/mwan/health-state"
timeout = "2s"

[daemon.modules.health.wan.att]
enabled = true
ping_count = 99
`

	var cfg config.Config
	if err := toml.Unmarshal([]byte(configTOML), &cfg); err != nil {
		t.Fatalf("toml.Unmarshal: %v", err)
	}

	if len(cfg.Daemon.WAN) != 0 {
		t.Fatalf("[daemon.wan] still decodes from TOML: %#v", cfg.Daemon.WAN)
	}

	if len(cfg.Daemon.Modules.WAN.Routes.InternalInterfaces) != 0 {
		t.Fatalf(
			"internal_iface still decodes from TOML: %q",
			cfg.Daemon.Modules.WAN.Routes.InternalInterfaces,
		)
	}

	if len(cfg.Daemon.Modules.Health.WAN) != 0 {
		t.Fatalf(
			"[daemon.modules.health.wan] still decodes from TOML: %#v",
			cfg.Daemon.Modules.Health.WAN,
		)
	}

	// TOML retains the health and route state paths.
	if cfg.Daemon.Modules.Health.StateFile != "/run/mwan-health.state" {
		t.Fatalf("health state_file did not parse: %q", cfg.Daemon.Modules.Health.StateFile)
	}

	if cfg.Daemon.Modules.WAN.Routes.HealthStateFile != "/run/mwan-health.state" {
		t.Fatalf(
			"wan.routes health_state_file did not parse: %q",
			cfg.Daemon.Modules.WAN.Routes.HealthStateFile,
		)
	}

	network := networkjson.Config{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []string{"192.0.2.0/29"},
		ProbeTimeoutMillis: 2000,
		WAN: map[string]config.DaemonWANEntry{
			"att": {
				Iface:         "enatt0",
				TableID:       100,
				FwMark:        1,
				FwMarkPrio:    100,
				FromPrio:      55,
				TranslationV6: testNPTPolicy("3d06:bad:b01:2300::/60"),
				V4Source:      "",
			},
			"webpass": {
				Iface:         "enwebpass0",
				TableID:       200,
				FwMark:        2,
				FwMarkPrio:    200,
				FromPrio:      56,
				TranslationV6: testNPTPolicy("3d06:bad:b01:2200::/60"),
				V4Source:      "10.241.204.2",
			},
		},
		Health: map[string]config.DaemonHealthWANSection{
			"att": {
				Enabled:              true,
				PingCount:            new(3),
				SuccessThreshold:     new(2),
				CheckIntervalSeconds: new(10),
				FailureThreshold:     new(2),
				RecoveryThreshold:    new(2),
				TargetsV4:            []string{"1.1.1.1", "8.8.8.8"},
				TargetsV6:            []string{"2606:4700:4700::1111", "2001:4860:4860::8888"},
				HTTPURLs:             []string{"https://ifconfig.co/ip"},
			},
			"webpass": {
				Enabled:              true,
				PingCount:            new(3),
				SuccessThreshold:     new(2),
				CheckIntervalSeconds: new(30),
				FailureThreshold:     new(2),
				RecoveryThreshold:    new(2),
				TargetsV4:            []string{"1.1.1.1", "8.8.8.8"},
				TargetsV6:            []string{"2606:4700:4700::1111", "2001:4860:4860::8888"},
				HTTPURLs:             []string{"https://ifconfig.co/ip"},
			},
		},
	}
	network.Apply(&cfg)

	set, err := Build(cfg.Daemon, "wan", kerneldp.New())
	if err != nil {
		t.Fatalf("Build(wan): %v", err)
	}

	wr, ok := set["wan.routes"].(wanroutes.Config)
	if !ok {
		t.Fatalf("wan.routes config missing or wrong type: %T", set["wan.routes"])
	}

	if wr.InternalInterfaces[0] != "enmwanbr0" {
		t.Fatalf("wan.routes internal iface = %q, want enmwanbr0", wr.InternalInterfaces[0])
	}

	if wr.HealthStateFile != "/run/mwan-health.state" {
		t.Fatalf(
			"wan.routes health state file = %q, want /run/mwan-health.state",
			wr.HealthStateFile,
		)
	}

	byName := map[string]wanroutes.WAN{}

	for _, w := range wr.WANs {
		byName[w.Name] = w
	}

	if byName["att"].Iface != "enatt0" || byName["webpass"].Iface != "enwebpass0" {
		t.Fatalf("wan.routes ifaces did not resolve from the network file: %#v", byName)
	}

	if byName["att"].TableID != 100 || byName["webpass"].V4Source != "10.241.204.2" {
		t.Fatalf("wan.routes routing fields did not resolve from the network file: %#v", byName)
	}

	hc, ok := set["health"].(health.Config)
	if !ok {
		t.Fatalf("health config missing or wrong type: %T", set["health"])
	}

	if hc.Timeout != 2*time.Second {
		t.Fatalf("health timeout = %s, want 2s", hc.Timeout)
	}

	if hc.Interval != 10*time.Second {
		t.Fatalf("health interval = %s, want the shortest provider interval 10s", hc.Interval)
	}

	if _, ok := set["npt"]; !ok {
		t.Fatal("wan role must build an npt config from the two-file load")
	}
}

// TestGatewayLoadWithoutNetworkTOML checks module configuration from network data
// while TOML supplies the health and route state paths.
func TestGatewayLoadWithoutNetworkTOML(t *testing.T) {
	t.Parallel()

	const configTOML = `
[daemon]
role = "wan"

[daemon.modules.wan.routes]
health_state_file = "/run/mwan-health.state"

[daemon.modules.health]
state_file = "/run/mwan-health.state"
`

	var cfg config.Config
	if err := toml.Unmarshal([]byte(configTOML), &cfg); err != nil {
		t.Fatalf("toml.Unmarshal: %v", err)
	}

	network := networkjson.Config{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []string{"192.0.2.0/29"},
		ProbeTimeoutMillis: 2000,
		WAN: map[string]config.DaemonWANEntry{
			"att": {
				Iface:         "enatt0",
				TableID:       100,
				FwMark:        1,
				FwMarkPrio:    100,
				FromPrio:      55,
				TranslationV6: testNPTPolicy("3d06:bad:b01:2300::/60"),
				V4Source:      "",
			},
		},
		Health: map[string]config.DaemonHealthWANSection{
			"att": {
				Enabled:              true,
				PingCount:            new(3),
				SuccessThreshold:     new(2),
				CheckIntervalSeconds: new(10),
				FailureThreshold:     new(2),
				RecoveryThreshold:    new(2),
				TargetsV4:            []string{"1.1.1.1", "8.8.8.8"},
				TargetsV6:            []string{"2606:4700:4700::1111", "2001:4860:4860::8888"},
				HTTPURLs:             []string{"https://ifconfig.co/ip"},
			},
		},
	}
	network.Apply(&cfg)

	set, err := Build(cfg.Daemon, "wan", kerneldp.New())
	if err != nil {
		t.Fatalf("Build(wan): %v", err)
	}

	nptConfig, ok := set["npt"].(npt.Config)
	if !ok {
		t.Fatalf("npt config missing or wrong type: %T", set["npt"])
	}

	if len(nptConfig.WANs) != 1 || nptConfig.WANs[0].Iface != "enatt0" {
		t.Fatalf("npt WAN list did not resolve: %#v", nptConfig.WANs)
	}

	wr, ok := set["wan.routes"].(wanroutes.Config)
	if !ok {
		t.Fatalf("wan.routes config missing or wrong type: %T", set["wan.routes"])
	}

	if wr.InternalNetworksV4[0] != "192.0.2.0/29" {
		t.Fatalf(
			"wan.routes internal net = %q, want the network file's value",
			wr.InternalNetworksV4[0],
		)
	}

	if wr.HealthStateFile != "/run/mwan-health.state" {
		t.Fatalf("wan.routes health state file = %q, want TOML's value", wr.HealthStateFile)
	}

	hc, ok := set["health"].(health.Config)
	if !ok {
		t.Fatalf("health config missing or wrong type: %T", set["health"])
	}

	if hc.StateFile != "/run/mwan-health.state" {
		t.Fatalf("health state file = %q, want TOML's value", hc.StateFile)
	}

	if len(hc.WANs) != 1 || hc.WANs[0].CheckInterval != 10*time.Second {
		t.Fatalf("health WAN list did not resolve: %#v", hc.WANs)
	}
}

func testNPTPolicy(external string) *config.IPv6Translation {
	return &config.IPv6Translation{
		Mode: config.TranslationNPTv6,
		NPT: &config.NPTv6Translation{
			InternalPrefix: netip.MustParsePrefix("3d06:bad:b01::/60"),
			ExternalSource: config.PrefixDelegated,
			ExpectedPrefix: netip.MustParsePrefix(external),
		},
	}
}
