package networkd_test

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/networkd"
)

// leasedLinkSpec is a link like monkeybrains: matched by hardware address,
// both families leased with a route metric and no gateway, and a delegation
// carrying every leaf the model names.
func leasedLinkSpec() interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    "enmbrains0",
		Name:  "enmbrains0",
		Owner: interfaceintent.OwnerNetworkd,
		Link: &interfaceintent.Link{
			Match: interfaceintent.Match{HardwareAddress: "02:00:5e:00:53:02"},
		},
		IPv4: &interfaceintent.IPv4{
			Family: interfaceintent.Family{
				Forwarding:  new(true),
				Addresses:   nil,
				DHCP:        new(true),
				Gateway:     netip.Addr{},
				RouteMetric: new(uint32(5000)),
			},
			SourceAddresses: nil,
		},
		IPv6: &interfaceintent.IPv6{
			Family: interfaceintent.Family{
				Forwarding:  new(true),
				Addresses:   nil,
				DHCP:        new(true),
				Gateway:     netip.Addr{},
				RouteMetric: new(uint32(5000)),
			},
			AcceptRA: new(true),
			Delegation: &interfaceintent.Delegation{
				Hint:                  netip.MustParsePrefix("::/56"),
				DUIDType:              "link-layer-time",
				DUID:                  "00:01:2a:5b:3c:4d:02:00:5e:00:53:02",
				WithoutRA:             "solicit",
				UseDelegatedPrefix:    new(true),
				RouterLifetimeSeconds: new(uint32(1800)),
			},
		},
	}
}

// vlanLinkSpec is a provider handed off on a tagged VLAN: no device match,
// a parent and a tag, and both families leased.
func vlanLinkSpec() interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    "ensonic0.101",
		Name:  "ensonic0.101",
		Owner: interfaceintent.OwnerNetworkd,
		Link: &interfaceintent.Link{
			VLAN: &interfaceintent.VLAN{Parent: "ensonic0", ID: 101},
		},
		IPv4: &interfaceintent.IPv4{
			Family: interfaceintent.Family{
				Forwarding:  new(true),
				Addresses:   nil,
				DHCP:        new(true),
				Gateway:     netip.Addr{},
				RouteMetric: nil,
			},
			SourceAddresses: nil,
		},
		IPv6: &interfaceintent.IPv6{
			Family: interfaceintent.Family{
				Forwarding:  new(true),
				Addresses:   nil,
				DHCP:        new(true),
				Gateway:     netip.Addr{},
				RouteMetric: nil,
			},
			AcceptRA:   new(true),
			Delegation: nil,
		},
	}
}

// readExpected reads one checked-in rendering.
func readExpected(t *testing.T, name string) string {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("..", "..", "internal", "networkd", "testdata", name))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	return string(want)
}

// assertFiles checks that the render produced exactly the named files, that
// each opens with the marker, and that each matches its checked-in file.
func assertFiles(t *testing.T, files map[string]string, expected map[string]string) {
	t.Helper()
	got := slices.Sorted(maps.Keys(files))
	names := slices.Sorted(maps.Keys(expected))
	if !slices.Equal(got, names) {
		t.Fatalf("Render produced %v, want %v", got, names)
	}

	for name, testdataName := range expected {
		content := files[name]
		if !strings.HasPrefix(content, networkd.Marker+"\n") {
			t.Fatalf("%s does not open with the marker:\n%s", name, content)
		}

		if want := readExpected(t, testdataName); content != want {
			t.Fatalf("%s mismatch:\ngot:\n%s\nwant:\n%s", name, content, want)
		}
	}
}

func TestRenderWritesAStaticLinkWithADelegation(t *testing.T) {
	t.Parallel()

	files, err := networkd.Render(staticLinkSpec(nil), 200)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	assertFiles(
		t,
		files,
		map[string]string{
			"20-enwebpass0.link":    "20-enwebpass0.link",
			"20-enwebpass0.network": "20-enwebpass0.network",
		},
	)
}

// TestRenderWritesALeasedLinkMetricOntoTheLease pins where a leased family's
// route metric lands: on the DHCPv4 client for IPv4 and on the router
// advertisement client for IPv6, because a leased family contributes no
// static route to carry it.
func TestRenderWritesALeasedLinkMetricOntoTheLease(t *testing.T) {
	t.Parallel()

	files, err := networkd.Render(leasedLinkSpec(), 300)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	assertFiles(
		t,
		files,
		map[string]string{
			"20-enmbrains0.link":    "20-enmbrains0.link",
			"20-enmbrains0.network": "20-enmbrains0.network",
		},
	)
}

// TestRenderAppendsFreeFormSectionsAfterTheTypedLines covers the three
// places a free-form section can land: under a heading the typed layer
// emits once, where the network manager reads a repeated heading as one
// section; as its own section when no typed leaf names the heading; and as
// its own section when the typed layer repeats the heading, because a
// repeated [Route] is a list of routes rather than one section.
func TestRenderAppendsFreeFormSectionsAfterTheTypedLines(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		files []interfaceintent.UnitFile
		want  string
	}{
		"a key under a typed heading": {
			files: networkSection("DHCPv6", "UseDNS", "no"),
			want:  "merge-typed-heading.network",
		},
		"a heading no leaf names": {
			files: networkSection("DHCPv4", "UseDNS", "no"),
			want:  "merge-new-heading.network",
		},
		"a heading the typed layer repeats": {
			files: []interfaceintent.UnitFile{
				{
					Kind: string(networkd.FileNetwork),
					Sections: []interfaceintent.UnitSection{
						{
							Index: 0,
							Name:  "Route",
							Entries: []interfaceintent.UnitEntry{
								{Index: 0, Key: "Destination", Value: "198.51.100.0/24"},
								{Index: 1, Key: "Gateway", Value: "203.0.113.1"},
							},
						},
					},
				},
			},
			want: "merge-repeated-heading.network",
		},
	}
	for name, tc := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				files, err := networkd.Render(staticLinkSpec(tc.files), 200)
				if err != nil {
					t.Fatalf("Render: %v", err)
				}

				assertFiles(
					t,
					files,
					map[string]string{
						"20-enwebpass0.link":    "20-enwebpass0.link",
						"20-enwebpass0.network": tc.want,
					},
				)
			},
		)
	}
}

// TestRenderWritesAVLANAsANetdevAndANetwork pins that a VLAN child produces
// its own two files and nothing named for its parent: the line that creates
// the VLAN lands in the parent's file, which is written from the parent's
// own specification.
func TestRenderWritesAVLANAsANetdevAndANetwork(t *testing.T) {
	t.Parallel()

	files, err := networkd.Render(vlanLinkSpec(), 600)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	assertFiles(
		t,
		files,
		map[string]string{
			"20-ensonic0.101.netdev":  "20-ensonic0.101.netdev",
			"20-ensonic0.101.network": "20-ensonic0.101.network",
		},
	)
}

// TestRenderRejectsAHardwareAddressOnAVLAN pins that a VLAN carrying a
// hardware address is refused rather than written: the address lands in a
// .link file, a VLAN has no device match to put in it, and a .link file with
// no match applies to every device.
func TestRenderRejectsAHardwareAddressOnAVLAN(t *testing.T) {
	t.Parallel()

	spec := vlanLinkSpec()
	spec.Link.HardwareAddress = "02:00:5e:00:53:03"
	_, err := networkd.Render(spec, 600)
	if err == nil {
		t.Fatal("Render wrote a .link file for a VLAN")
	}

	const want = "ensonic0.101: hardware-address is set on a VLAN, which has no .link file to carry it"
	if err.Error() != want {
		t.Fatalf("Render error = %q, want %q", err, want)
	}
}

// parentLinkSpec is the physical link a VLAN is created on: matched by
// driver, with no addressing of its own, the way a tagged hand-off's parent
// looks when every address sits on the VLAN.
func parentLinkSpec() interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    "ensonic0",
		Name:  "ensonic0",
		Owner: interfaceintent.OwnerNetworkd,
		Link: &interfaceintent.Link{
			Match: interfaceintent.Match{Driver: "e1000e"},
		},
	}
}

// mustWrite puts content in dir under name.
func mustWrite(t *testing.T, dir string, name string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// assertOnDisk compares one written file against its checked-in rendering.
func assertOnDisk(t *testing.T, dir string, name string, testdataName string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	if want := readExpected(t, testdataName); string(got) != want {
		t.Fatalf("%s on disk mismatch:\ngot:\n%s\nwant:\n%s", name, got, want)
	}
}

func TestWriteDirPrunesOnlyItsOwnStaleFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mustWrite(t, dir, "20-enwebpass0.network", networkd.Marker+"\n[Match]\nName=old\n")
	mustWrite(t, dir, "10-mgmt.network", "[Match]\nName=enmgmt0\n")

	changed, err := networkd.WriteDir(
		dir,
		[]interfaceintent.Connection{leasedLinkSpec()},
		map[connectionid.ID]int{"enmbrains0": 300},
		nil,
	)
	if err != nil {
		t.Fatalf("WriteDir: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "20-enwebpass0.network")); !os.IsNotExist(err) {
		t.Fatal("a stale file this package wrote was kept")
	}

	if _, err := os.Stat(filepath.Join(dir, "10-mgmt.network")); err != nil {
		t.Fatalf("a file this package did not write was removed: %v", err)
	}

	want := []networkd.Change{
		{
			File:      "20-enmbrains0.link",
			Kind:      networkd.FileLink,
			Interface: "enmbrains0",
			Removed:   false,
		},
		{
			File:      "20-enmbrains0.network",
			Kind:      networkd.FileNetwork,
			Interface: "enmbrains0",
			Removed:   false,
		},
		{File: "20-enwebpass0.network", Kind: networkd.FileNetwork, Interface: "", Removed: true},
	}
	if !slices.Equal(changed, want) {
		t.Fatalf("WriteDir changed %+v, want %+v", changed, want)
	}

	assertOnDisk(t, dir, "20-enmbrains0.link", "20-enmbrains0.link")
	assertOnDisk(t, dir, "20-enmbrains0.network", "20-enmbrains0.network")

	// The second pass is the point: identical content must not touch a file,
	// because a changed modification time on a .link file is a reason for
	// udev to act.
	again, err := networkd.WriteDir(
		dir,
		[]interfaceintent.Connection{leasedLinkSpec()},
		map[connectionid.ID]int{"enmbrains0": 300},
		nil,
	)
	if err != nil {
		t.Fatalf("WriteDir second pass: %v", err)
	}

	if len(again) != 0 {
		t.Fatalf("WriteDir rewrote unchanged files: %+v", again)
	}
}

// TestWriteDirNamesAVLANInItsParentsFile pins that the line creating a VLAN
// lands in the parent's own .network file, built from the child's parent
// leaf, because no entry declares its own children.
func TestWriteDirNamesAVLANInItsParentsFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	changed, err := networkd.WriteDir(
		dir,
		[]interfaceintent.Connection{parentLinkSpec(), vlanLinkSpec()},
		map[connectionid.ID]int{"ensonic0.101": 600},
		nil,
	)
	if err != nil {
		t.Fatalf("WriteDir: %v", err)
	}

	if len(changed) != 4 {
		t.Fatalf("WriteDir changed %d files, want 4: %+v", len(changed), changed)
	}

	assertOnDisk(t, dir, "20-ensonic0.link", "20-ensonic0.link")
	assertOnDisk(t, dir, "20-ensonic0.network", "20-ensonic0.network")
	assertOnDisk(t, dir, "20-ensonic0.101.netdev", "20-ensonic0.101.netdev")
	assertOnDisk(t, dir, "20-ensonic0.101.network", "20-ensonic0.101.network")
}

func TestWriteDirKeepsNonProviderParentOutOfProviderTable(t *testing.T) {
	t.Parallel()

	parent := parentLinkSpec()
	parent.Roles = interfaceintent.RoleParent
	parent.IPv4 = &interfaceintent.IPv4{
		Family: interfaceintent.Family{Gateway: netip.MustParseAddr("192.0.2.1")},
	}
	dir := t.TempDir()
	_, err := networkd.WriteDir(
		dir,
		[]interfaceintent.Connection{parent, vlanLinkSpec()},
		map[connectionid.ID]int{"ensonic0.101": 600},
		nil,
	)
	if err != nil {
		t.Fatalf("WriteDir: %v", err)
	}

	content, err := os.ReadFile(filepath.Join(dir, "20-ensonic0.network"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	if !strings.Contains(string(content), "VLAN=ensonic0.101\n") {
		t.Fatalf("parent has no VLAN attachment:\n%s", content)
	}

	if !strings.Contains(string(content), "Gateway=192.0.2.1\n") {
		t.Fatalf("parent has no main route:\n%s", content)
	}

	if strings.Contains(string(content), "Table=") {
		t.Fatalf("parent has a provider table route:\n%s", content)
	}
}

// TestWriteDirWritesNothingWhenASetIsRefused covers the two refusals: a VLAN
// whose parent has no rendered file, which nothing would create, and two
// specifications naming one interface, which would write one file twice.
// Each refusal leaves the directory as it was, because a partial set is a
// gateway whose links come up differently after a reboot.
func TestWriteDirWritesNothingWhenASetIsRefused(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		specs []interfaceintent.Connection
		want  string
	}{
		"vlan parent renders nothing": {
			specs: []interfaceintent.Connection{vlanLinkSpec()},
			want:  "ensonic0.101: vlan parent ensonic0 has no rendered .network file to name the VLAN in",
		},
		"one interface twice": {
			specs: []interfaceintent.Connection{staticLinkSpec(nil), staticLinkSpec(nil)},
			want:  "enwebpass0: rendered twice",
		},
	}
	for name, tc := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				dir := t.TempDir()
				mustWrite(t, dir, "20-enwebpass0.network", networkd.Marker+"\n[Match]\nName=old\n")
				_, err := networkd.WriteDir(
					dir,
					tc.specs,
					map[connectionid.ID]int{"ensonic0.101": 600, "enwebpass0": 200},
					nil,
				)
				if err == nil {
					t.Fatal("WriteDir accepted the set")
				}

				if err.Error() != tc.want {
					t.Fatalf("WriteDir error = %q, want %q", err, tc.want)
				}

				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatalf("ReadDir: %v", err)
				}

				if len(entries) != 1 || entries[0].Name() != "20-enwebpass0.network" {
					t.Fatalf("directory changed after a refusal: %v", entries)
				}
			},
		)
	}
}

const systemBusAddressEnv = "DBUS_SYSTEM_BUS_ADDRESS"

// An absent system bus socket is the early-boot state before dbus starts.
// networkd is not running then and reads the unit files when it starts.
func TestReloadIfRunningTreatsAbsentSystemBusAsNotRunning(t *testing.T) {
	missingSocket := filepath.Join(t.TempDir(), "system_bus_socket")
	t.Setenv(systemBusAddressEnv, "unix:path="+missingSocket)

	if err := networkd.ReloadIfRunning(t.Context()); err != nil {
		t.Fatalf("ReloadIfRunning with an absent system bus socket returned %v; want nil", err)
	}
}

// A path that exists but accepts no connection is a real connection failure.
func TestReloadIfRunningReturnsErrorForOtherConnectionFailures(t *testing.T) {
	notASocket := filepath.Join(t.TempDir(), "system_bus_socket")
	if err := os.WriteFile(notASocket, nil, 0o600); err != nil {
		t.Fatalf("create regular file: %v", err)
	}

	t.Setenv(systemBusAddressEnv, "unix:path="+notASocket)

	if err := networkd.ReloadIfRunning(t.Context()); err == nil {
		t.Fatal("ReloadIfRunning with a non-socket path returned nil; want an error")
	}
}

// staticLinkSpec is a link like webpass: matched by driver, a static IPv4
// address, a DHCPv6 client with a delegation, and free-form sections the
// caller chooses.
func staticLinkSpec(files []interfaceintent.UnitFile) interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    "enwebpass0",
		Name:  "enwebpass0",
		Owner: interfaceintent.OwnerNetworkd,
		Link: &interfaceintent.Link{
			Match:           interfaceintent.Match{Driver: "igc"},
			HardwareAddress: "02:00:5e:00:53:01",
		},
		IPv4: &interfaceintent.IPv4{
			Family: interfaceintent.Family{
				Forwarding: new(true),
				Addresses: []interfaceintent.Address{
					{
						Prefix:  netip.MustParsePrefix("203.0.113.2/29"),
						Purpose: interfaceintent.PurposeLocal,
					},
				},
				DHCP:        new(false),
				Gateway:     netip.MustParseAddr("203.0.113.1"),
				RouteMetric: new(uint32(10)),
			},
		},
		IPv6: &interfaceintent.IPv6{
			Family:   interfaceintent.Family{Forwarding: new(true), DHCP: new(true)},
			AcceptRA: new(true),
			Delegation: &interfaceintent.Delegation{
				Hint:     netip.MustParsePrefix("::/56"),
				DUIDType: "link-layer-time",
				DUID:     "00:01:2a:5b:3c:4d:02:00:5e:00:53:01",
			},
		},
		Networkd: files,
	}
}

// networkSection builds one free-form section of the .network file.
func networkSection(name string, key string, value string) []interfaceintent.UnitFile {
	return []interfaceintent.UnitFile{
		{
			Kind: string(networkd.FileNetwork),
			Sections: []interfaceintent.UnitSection{
				{
					Index:   0,
					Name:    name,
					Entries: []interfaceintent.UnitEntry{{Index: 0, Key: key, Value: value}},
				},
			},
		},
	}
}

func TestValidateRejectsAKeySetByBothLayers(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		files []interfaceintent.UnitFile
		want  string
	}{
		"delegation hint": {
			files: networkSection("DHCPv6", "PrefixDelegationHint", "::/60"),
			want:  "networkd section DHCPv6 key PrefixDelegationHint is set by the delegation hint leaf; remove one",
		},
		// Both dhcp leaves fold into one DHCP= line, so the free-form key
		// collides with whichever family the entry typed.
		"folded dhcp": {
			files: networkSection("Network", "DHCP", "yes"),
			want:  "networkd section Network key DHCP is set by the ipv6 dhcp leaf; remove one",
		},
		"static address": {
			files: networkSection("Network", "Address", "203.0.113.3/29"),
			want:  "networkd section Network key Address is set by the ipv4 address leaf; remove one",
		},
		"driver match in the link file": {
			files: []interfaceintent.UnitFile{
				{
					Kind: string(networkd.FileLink),
					Sections: []interfaceintent.UnitSection{
						{
							Index: 0,
							Name:  "Match",
							Entries: []interfaceintent.UnitEntry{
								{Index: 0, Key: "Driver", Value: "e1000e"},
							},
						},
					},
				},
			},
			want: "networkd section Match key Driver is set by the match driver leaf; remove one",
		},
	}
	for name, tc := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				err := networkd.Validate(staticLinkSpec(tc.files))
				if err == nil {
					t.Fatal("Validate accepted a key set by both layers")
				}

				if err.Error() != tc.want {
					t.Fatalf("Validate error = %q, want %q", err, tc.want)
				}
			},
		)
	}
}

func TestValidateAcceptsAKeyNoTypedLeafSets(t *testing.T) {
	t.Parallel()

	cases := map[string][]interfaceintent.UnitFile{
		"a key under a typed heading": networkSection("DHCPv6", "UseDNS", "no"),
		"a heading no leaf names":     networkSection("DHCPv4", "UseDNS", "no"),
		// The typed table places a key in one file kind, so the same key in
		// another kind is the network manager's to judge rather than a
		// doubled leaf.
		"a typed key in another file": {
			{
				Kind: string(networkd.FileNetdev),
				Sections: []interfaceintent.UnitSection{
					{
						Index: 0,
						Name:  "Match",
						Entries: []interfaceintent.UnitEntry{
							{Index: 0, Key: "Driver", Value: "igc"},
						},
					},
				},
			},
		},
		"no free-form content": nil,
	}
	for name, files := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				if err := networkd.Validate(staticLinkSpec(files)); err != nil {
					t.Fatalf("Validate rejected a key no typed leaf sets: %v", err)
				}
			},
		)
	}
}

// TestValidateOccupiesTheLeaseMetricOnlyWithoutAGateway pins that a route
// metric occupies the lease client's key only on a family with no gateway:
// a family with a gateway carries its metric on its static route, so the
// lease client's key is free for the operator to set.
func TestValidateOccupiesTheLeaseMetricOnlyWithoutAGateway(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		section string
		key     string
		want    string
	}{
		"ipv4": {
			section: "DHCPv4",
			key:     "RouteMetric",
			want:    "networkd section DHCPv4 key RouteMetric is set by the ipv4 route-metric leaf; remove one",
		},
		"ipv6": {
			section: "IPv6AcceptRA",
			key:     "RouteMetric",
			want:    "networkd section IPv6AcceptRA key RouteMetric is set by the ipv6 route-metric leaf; remove one",
		},
	}
	for name, tc := range cases {
		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				leased := leasedLinkSpec()
				leased.Networkd = networkSection(tc.section, tc.key, "100")
				err := networkd.Validate(leased)
				if err == nil {
					t.Fatal("Validate accepted a lease metric set by both layers")
				}

				if err.Error() != tc.want {
					t.Fatalf("Validate error = %q, want %q", err, tc.want)
				}

				static := staticLinkSpec(networkSection(tc.section, tc.key, "100"))
				static.IPv6.Gateway = netip.MustParseAddr("2001:db8::1")
				static.IPv6.RouteMetric = new(uint32(10))
				if err := networkd.Validate(static); err != nil {
					t.Fatalf("Validate rejected a lease metric on a family with a gateway: %v", err)
				}
			},
		)
	}
}

// TestValidateReadsOnlyTheLeavesTheSpecSets pins that an unset typed leaf
// occupies nothing: a spec that types no delegation may carry the delegation
// keys free-form, which is how a shape gains typed leaves later without a
// renderer change.
func TestValidateReadsOnlyTheLeavesTheSpecSets(t *testing.T) {
	t.Parallel()

	spec := staticLinkSpec(networkSection("DHCPv6", "PrefixDelegationHint", "::/60"))
	spec.IPv6.Delegation = nil
	if err := networkd.Validate(spec); err != nil {
		t.Fatalf("Validate rejected a free-form key whose typed leaf is unset: %v", err)
	}

	spec = staticLinkSpec(networkSection("Network", "DHCP", "yes"))
	spec.IPv4.DHCP = nil
	spec.IPv6.DHCP = nil
	if err := networkd.Validate(spec); err != nil {
		t.Fatalf("Validate rejected a free-form DHCP key with neither dhcp leaf set: %v", err)
	}
}
