package netpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
)

var errSyntheticSetup = errors.New("synthetic bind failure")

func TestSettingsForConnectionIPv6AddrGenMode(t *testing.T) {
	t.Parallel()

	withoutIPv6 := interfaceintent.Connection{
		ID:    connectionid.ID("wan-v4"),
		Name:  "enwan0",
		Owner: interfaceintent.OwnerMWAN,
	}
	for _, setting := range SettingsForConnection(withoutIPv6) {
		if setting.Family == FamilyIPv6 &&
			setting.Leaf == SysctlLeafAddrGenMode {
			t.Fatalf("unexpected addr_gen_mode without IPv6: %+v", setting)
		}
	}

	acceptRA := true
	autoConf := true
	acceptRADefaultRoute := true
	withIPv6 := interfaceintent.Connection{
		ID:    connectionid.ID("wan-v6"),
		Name:  "enwan0",
		Owner: interfaceintent.OwnerMWAN,
		IPv6: &interfaceintent.IPv6{
			AcceptRA:             &acceptRA,
			AutoConf:             &autoConf,
			AcceptRADefaultRoute: &acceptRADefaultRoute,
		},
	}

	settings := SettingsForConnection(withIPv6)
	want := Setting{
		Family: FamilyIPv6,
		Leaf:   SysctlLeafAddrGenMode,
		Value:  AddrGenModeEUI64,
	}
	addrGenIndex := slices.Index(settings, want)
	if addrGenIndex < 0 {
		t.Fatalf("SettingsForConnection omitted %+v: %+v", want, settings)
	}

	laterLeaves := []string{
		SysctlLeafAcceptRA,
		"autoconf",
		"accept_ra_defrtr",
	}
	for _, laterLeaf := range laterLeaves {
		laterIndex := slices.IndexFunc(
			settings,
			func(setting Setting) bool {
				return setting.Family == FamilyIPv6 &&
					setting.Leaf == laterLeaf
			},
		)
		if laterIndex < 0 {
			t.Fatalf("SettingsForConnection omitted ipv6/%s: %+v", laterLeaf, settings)
		}

		if addrGenIndex >= laterIndex {
			t.Fatalf(
				"ipv6/%s (%d) must precede ipv6/%s (%d)",
				SysctlLeafAddrGenMode,
				addrGenIndex,
				laterLeaf,
				laterIndex,
			)
		}
	}
}

func TestJournalForBootAndRestoreOrder(t *testing.T) {
	t.Parallel()

	original := Journal{
		BootID: "boot-1",
		Fields: []Field{
			{
				ConnectionID: "wan0",
				Family:       FamilyIPv6,
				Leaf:         SysctlLeafAcceptRA,
				Original:     "2",
			},
			{
				ConnectionID: "wan0",
				Family:       FamilyIPv6,
				Leaf:         "autoconf",
				Original:     "1",
			},
			{
				ConnectionID: "wan1",
				Family:       FamilyIPv6,
				Leaf:         SysctlLeafAcceptRA,
				Original:     "0",
			},
		},
	}

	sameBoot := JournalForBoot(original, "boot-1")
	if len(sameBoot.Fields) != 3 {
		t.Fatalf("same boot fields = %d, want 3", len(sameBoot.Fields))
	}

	newBoot := JournalForBoot(original, "boot-2")
	if newBoot.BootID != "boot-2" || len(newBoot.Fields) != 0 {
		t.Fatalf("new boot journal = %+v, want empty boot-2", newBoot)
	}

	SortForRestore(sameBoot.Fields)
	if sameBoot.Fields[0].Original != "0" {
		t.Fatalf("first restore = %+v, want original=0", sameBoot.Fields[0])
	}

	if sameBoot.Fields[1].Leaf != "autoconf" {
		t.Fatalf("second restore = %+v, want autoconf", sameBoot.Fields[1])
	}

	if sameBoot.Fields[2].Original != "2" {
		t.Fatalf("third restore = %+v, want original=2", sameBoot.Fields[2])
	}
}

func TestIsOwnedValueAndKeys(t *testing.T) {
	t.Parallel()

	pending := "2"
	verified := "0"
	field := Field{Pending: &pending, Verified: &verified}
	if !IsOwnedValue(field, "2") || !IsOwnedValue(field, "0") {
		t.Fatal("expected pending and verified values to be owned")
	}

	if IsOwnedValue(field, "1") {
		t.Fatal("unexpected external value treated as owned")
	}

	if got := FieldKey("wan0", FamilyIPv6, SysctlLeafAcceptRA); got != "wan0/ipv6/accept_ra" {
		t.Fatalf("FieldKey = %q", got)
	}

	if got := SysctlKey(
		FamilyIPv6,
		"enwan0",
		SysctlLeafAcceptRA,
	); got != "net.ipv6.conf.enwan0.accept_ra" {
		t.Fatalf("SysctlKey = %q", got)
	}
}

func TestOwnershipIdentityAndMatchesIdentity(t *testing.T) {
	t.Parallel()

	aliased := LinkIdentityInfo{
		Index:        7,
		Alias:        "mwan-wan0",
		PermHWAddr:   "02:00:00:00:00:01",
		HardwareAddr: "02:00:00:00:00:02",
	}
	if got := OwnershipIdentity(aliased); got != "alias:mwan-wan0" {
		t.Fatalf("alias identity = %q", got)
	}

	if !MatchesIdentity(aliased, 7, "alias:mwan-wan0") {
		t.Fatal("expected matching alias identity")
	}

	if MatchesIdentity(aliased, 8, "alias:mwan-wan0") {
		t.Fatal("expected different index to fail match")
	}

	permMAC := LinkIdentityInfo{
		Index:        4,
		PermHWAddr:   "02:00:00:00:00:01",
		HardwareAddr: "02:00:00:00:00:02",
	}
	if got := OwnershipIdentity(permMAC); got != "mac:02:00:00:00:00:01" {
		t.Fatalf("perm MAC identity = %q", got)
	}

	hwMAC := LinkIdentityInfo{
		Index:        5,
		HardwareAddr: "02:00:00:00:00:02",
	}
	if got := OwnershipIdentity(hwMAC); got != "mac:02:00:00:00:00:02" {
		t.Fatalf("hw MAC identity = %q", got)
	}
}

func TestLeaseElapsedAndRebaseDeadline(t *testing.T) {
	t.Parallel()

	baseWall := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	saved := ClockSnapshot{
		WallTime: baseWall,
		BootID:   "boot-a",
		Uptime:   100 * time.Second,
	}
	current := ClockSnapshot{
		WallTime: baseWall.Add(25 * time.Second),
		BootID:   "boot-a",
		Uptime:   120 * time.Second,
	}

	elapsed, err := LeaseElapsed(saved, current)
	if err != nil {
		t.Fatalf("LeaseElapsed same boot: %v", err)
	}

	if elapsed != 20*time.Second {
		t.Fatalf("elapsed = %v, want 20s", elapsed)
	}

	rebased := RebaseDeadline(baseWall.Add(time.Hour), saved, current, elapsed)
	want := current.WallTime.Add(time.Hour - 20*time.Second)
	if !rebased.Equal(want) {
		t.Fatalf("rebased = %v, want %v", rebased, want)
	}

	if zero := RebaseDeadline(time.Time{}, saved, current, elapsed); !zero.IsZero() {
		t.Fatalf("zero deadline became %v", zero)
	}

	backward := ClockSnapshot{
		WallTime: baseWall.Add(5 * time.Second),
		BootID:   "boot-a",
		Uptime:   90 * time.Second,
	}
	if _, err := LeaseElapsed(saved, backward); !errors.Is(err, ErrLeaseUptimeBackward) {
		t.Fatalf("backward uptime err = %v", err)
	}

	rebooted := ClockSnapshot{
		WallTime: baseWall.Add(30 * time.Second),
		BootID:   "boot-b",
		Uptime:   5 * time.Second,
	}
	elapsed, err = LeaseElapsed(saved, rebooted)
	if err != nil || elapsed != 30*time.Second {
		t.Fatalf("reboot elapsed=%v err=%v", elapsed, err)
	}
}

func TestRecoveryHelpersAndRecords(t *testing.T) {
	t.Parallel()

	if err := ValidateRecoveryDir("/var/lib/mwan/leases"); err != nil {
		t.Fatalf("ValidateRecoveryDir: %v", err)
	}

	if err := ValidateRecoveryDir("relative"); !errors.Is(err, ErrRecoveryDirRequired) {
		t.Fatalf("relative dir err = %v", err)
	}

	name := RecoveryFilename("wan-isp1", "dhcpv4")
	if _, err := ParseRecoveryFilename(name); err != nil {
		t.Fatalf("ParseRecoveryFilename(%q): %v", name, err)
	}

	if _, err := ParseRecoveryFilename("notes.txt"); !errors.Is(err, ErrUnknownRecoveryFilename) {
		t.Fatalf("unknown filename err = %v", err)
	}

	hw := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	if id := DHCPv4Identity(nil, hw); id[0] != 2 {
		t.Fatalf("hardware identity prefix = %d, want 2", id[0])
	}

	if id := DHCPv4Identity([]byte{0xaa}, hw); id[0] != 1 {
		t.Fatalf("client ID prefix = %d, want 1", id[0])
	}

	var parsed struct {
		Name string `json:"name"`
	}
	if err := DecodeStrictJSON(
		[]byte(`{"name":"ok"}`),
		func(decoder *json.Decoder) error { return decoder.Decode(&parsed) },
	); err != nil {
		t.Fatalf("DecodeStrictJSON valid: %v", err)
	}

	if err := DecodeStrictJSON(
		[]byte(`{"name":"ok"}{}`),
		func(decoder *json.Decoder) error { return decoder.Decode(&parsed) },
	); !errors.Is(err, ErrTrailingJSONValue) {
		t.Fatalf("DecodeStrictJSON trailing err = %v", err)
	}

	receipts := ReleaseReceipts{NPTEdges: 1}
	if !receipts.Released() {
		t.Fatal("expected current-boot NPT edge only to count as released")
	}

	receipts.KernelFields = 1
	if receipts.Released() {
		t.Fatal("expected kernel field to block release")
	}

	if !IsUnspecifiedGateway("0.0.0.0") || !IsUnspecifiedGateway("::") {
		t.Fatal("expected unspecified gateways to match")
	}

	kept := map[netip.Prefix]bool{
		netip.MustParsePrefix("192.0.2.10/24"): true,
	}
	if !RetainedPrefix("192.0.2.10/24", kept) {
		t.Fatal("expected retained prefix match")
	}

	_, isDefault, err := ParseRouteDestination("")
	if err != nil || !isDefault {
		t.Fatalf("empty destination default=%v err=%v", isDefault, err)
	}
}

func TestProbeSetupError(t *testing.T) {
	t.Parallel()

	if err := NewProbeSetupError(nil); err != nil {
		t.Fatalf("nil cause returned %v", err)
	}

	if err := NewProbeSetupError(context.Canceled); !errors.Is(err, context.Canceled) ||
		IsProbeSetupError(err) {
		t.Fatalf("context.Canceled should pass through unwrapped, got %v", err)
	}

	wrapped := NewProbeSetupError(errSyntheticSetup)
	if !IsProbeSetupError(wrapped) {
		t.Fatalf("expected IsProbeSetupError true for %v", wrapped)
	}

	if !errors.Is(wrapped, errSyntheticSetup) {
		t.Fatalf("expected unwrap to match synthetic error")
	}
}
