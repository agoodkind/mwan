package netlink

// Kernel policy unit tests verify per-link sysctl ordering, journal recording,
// and restoration for MWAN-owned connections without mutating live /proc/sys.
//
// Example:
//
//	An MWAN-owned connection with IPv6 intent sets
//	net.ipv6.conf.<dev>.addr_gen_mode to "0" before accept_ra and restores
//	a recorded original value of "1" when IPv6 intent is removed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"goodkind.io/mwan/core/netstate"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
)

var errFakeSysctlKeyMissing = errors.New("fake sysctl key missing")

type fakeKernelPolicySysctl struct {
	values map[string]string
	writes []string
}

func (f *fakeKernelPolicySysctl) Get(_ context.Context, key string) (string, error) {
	value, ok := f.values[key]
	if !ok {
		return "", fmt.Errorf("%w: %s", errFakeSysctlKeyMissing, key)
	}

	return value, nil
}

func (f *fakeKernelPolicySysctl) Set(_ context.Context, key, value string) error {
	f.values[key] = value
	f.writes = append(f.writes, key+"="+value)

	return nil
}

func (*fakeKernelPolicySysctl) DryRun() bool { return false }

func TestKernelPolicySettingsIPv6AddrGenMode(t *testing.T) {
	t.Parallel()

	withoutIPv6 := interfaceintent.Connection{
		ID:    connectionid.ID("wan-v4"),
		Name:  "enwan0",
		Owner: interfaceintent.OwnerMWAN,
	}
	for _, setting := range kernelPolicySettings(withoutIPv6) {
		if setting.family == familyNameIPv6 && setting.leaf == sysctlLeafAddrGenMode {
			t.Fatalf("unexpected addr_gen_mode setting without IPv6 intent: %+v", setting)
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

	settings := kernelPolicySettings(withIPv6)
	want := kernelPolicySetting{
		family: familyNameIPv6,
		leaf:   sysctlLeafAddrGenMode,
		value:  addrGenModeEUI64,
	}
	addrGenIndex := slices.Index(settings, want)
	if addrGenIndex < 0 {
		t.Fatalf("kernelPolicySettings omitted %+v: %+v", want, settings)
	}

	for _, laterLeaf := range []string{sysctlLeafAcceptRA, "autoconf", "accept_ra_defrtr"} {
		laterIndex := slices.IndexFunc(
			settings,
			func(setting kernelPolicySetting) bool {
				return setting.family == familyNameIPv6 && setting.leaf == laterLeaf
			},
		)
		if laterIndex < 0 {
			t.Fatalf("kernelPolicySettings omitted ipv6/%s: %+v", laterLeaf, settings)
		}

		if addrGenIndex >= laterIndex {
			t.Fatalf(
				"ipv6/%s at index %d must precede ipv6/%s at index %d: %+v",
				sysctlLeafAddrGenMode,
				addrGenIndex,
				laterLeaf,
				laterIndex,
				settings,
			)
		}
	}
}

func TestOwnedKernelPolicyAddrGenModePrepareAndRestore(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("owned kernel policy reconciler requires Linux netlink and /proc/sys")
	}

	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("lookup loopback link: %v", err)
	}

	devName := link.Attrs().Name
	addrGenKey := "net.ipv6.conf." + devName + "." + sysctlLeafAddrGenMode
	acceptRAKey := "net.ipv6.conf." + devName + "." + sysctlLeafAcceptRA
	autoConfKey := "net.ipv6.conf." + devName + ".autoconf"
	defRtrKey := "net.ipv6.conf." + devName + ".accept_ra_defrtr"
	arpIgnoreKey := "net.ipv4.conf." + devName + ".arp_ignore"

	acceptRA := true
	connection := interfaceintent.Connection{
		ID:    connectionid.ID("wan0"),
		Name:  devName,
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind: interfaceintent.KindNamed,
		},
		IPv6: &interfaceintent.IPv6{
			AcceptRA: &acceptRA,
		},
	}
	ready := netstate.OwnedLinkResult{
		ConnectionID: connection.ID.String(),
		Name:         devName,
		ActualName:   devName,
		IfIndex:      link.Attrs().Index,
		Status:       netstate.OwnedLinkReady,
	}

	sysctl := &fakeKernelPolicySysctl{
		values: map[string]string{
			arpIgnoreKey: "0",
			addrGenKey:   "1",
			acceptRAKey:  "0",
			autoConfKey:  "0",
			defRtrKey:    "0",
		},
	}
	journalPath := filepath.Join(t.TempDir(), "kernel-policy.json")
	reconciler, err := NewOwnedKernelPolicyReconciler(journalPath, sysctl, testJournalIO())
	if err != nil {
		t.Fatalf("new reconciler: %v", err)
	}

	if err := reconciler.PrepareLink(t.Context(), nil, connection, ready); err != nil {
		t.Fatalf("PrepareLink: %v", err)
	}

	if got := sysctl.values[addrGenKey]; got != addrGenModeEUI64 {
		t.Fatalf("%s = %q after PrepareLink, want %q", addrGenKey, got, addrGenModeEUI64)
	}

	addrGenWrite := slices.Index(sysctl.writes, addrGenKey+"="+addrGenModeEUI64)
	acceptRAWrite := slices.Index(sysctl.writes, acceptRAKey+"=2")
	if addrGenWrite < 0 || acceptRAWrite < 0 || addrGenWrite >= acceptRAWrite {
		t.Fatalf("unexpected sysctl write order: %v", sysctl.writes)
	}

	assertJournalAddrGenMode(t, journalPath, connection.ID.String(), "1", addrGenModeEUI64)

	// Reconcile on an already-prepared link keeps addr_gen_mode at "0" and
	// preserves Original "1".
	if err := reconciler.Reconcile(
		t.Context(),
		[]interfaceintent.Connection{connection},
		[]netstate.OwnedLinkResult{ready},
	); err != nil {
		t.Fatalf("Reconcile with IPv6: %v", err)
	}

	if got := sysctl.values[addrGenKey]; got != addrGenModeEUI64 {
		t.Fatalf("%s = %q after Reconcile, want %q", addrGenKey, got, addrGenModeEUI64)
	}

	assertJournalAddrGenMode(t, journalPath, connection.ID.String(), "1", addrGenModeEUI64)

	// Removing IPv6 from the connection restores the recorded original "1".
	connection.IPv6 = nil
	if err := reconciler.Reconcile(
		t.Context(),
		[]interfaceintent.Connection{connection},
		[]netstate.OwnedLinkResult{ready},
	); err != nil {
		t.Fatalf("Reconcile without IPv6: %v", err)
	}

	if got := sysctl.values[addrGenKey]; got != "1" {
		t.Fatalf("%s = %q after removing IPv6, want %q", addrGenKey, got, "1")
	}

	assertJournalNoAddrGenMode(t, journalPath, connection.ID.String())
}

func TestOwnedKernelPolicyAddrGenModeReconcileDirect(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("owned kernel policy reconciler requires Linux netlink and /proc/sys")
	}

	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("lookup loopback link: %v", err)
	}

	devName := link.Attrs().Name
	addrGenKey := "net.ipv6.conf." + devName + "." + sysctlLeafAddrGenMode
	arpIgnoreKey := "net.ipv4.conf." + devName + ".arp_ignore"

	connection := interfaceintent.Connection{
		ID:    connectionid.ID("wan1"),
		Name:  devName,
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind: interfaceintent.KindNamed,
		},
		IPv6: &interfaceintent.IPv6{},
	}
	ready := netstate.OwnedLinkResult{
		ConnectionID: connection.ID.String(),
		Name:         devName,
		ActualName:   devName,
		IfIndex:      link.Attrs().Index,
		Status:       netstate.OwnedLinkReady,
	}

	sysctl := &fakeKernelPolicySysctl{
		values: map[string]string{
			arpIgnoreKey: "0",
			addrGenKey:   "1",
		},
	}
	journalPath := filepath.Join(t.TempDir(), "kernel-policy.json")
	reconciler, err := NewOwnedKernelPolicyReconciler(journalPath, sysctl, testJournalIO())
	if err != nil {
		t.Fatalf("new reconciler: %v", err)
	}

	if err := reconciler.Reconcile(
		t.Context(),
		[]interfaceintent.Connection{connection},
		[]netstate.OwnedLinkResult{ready},
	); err != nil {
		t.Fatalf("Reconcile with IPv6: %v", err)
	}

	if got := sysctl.values[addrGenKey]; got != addrGenModeEUI64 {
		t.Fatalf("%s = %q after Reconcile, want %q", addrGenKey, got, addrGenModeEUI64)
	}

	assertJournalAddrGenMode(t, journalPath, connection.ID.String(), "1", addrGenModeEUI64)
}

func assertJournalAddrGenMode(
	t *testing.T,
	path string,
	connID string,
	wantOriginal string,
	wantVerified string,
) {
	t.Helper()

	journal := readTestKernelPolicyJournal(t, path)
	for _, field := range journal.Fields {
		if field.ConnectionID != connID || field.Family != familyNameIPv6 ||
			field.Leaf != sysctlLeafAddrGenMode {
			continue
		}

		if field.Original != wantOriginal {
			t.Fatalf("journal Original = %q, want %q", field.Original, wantOriginal)
		}

		if field.Pending != nil {
			t.Fatalf("journal Pending = %q, want nil", *field.Pending)
		}

		if field.Verified == nil || *field.Verified != wantVerified {
			t.Fatalf("journal Verified = %v, want %q", field.Verified, wantVerified)
		}

		return
	}

	t.Fatalf(
		"journal omitted %s/%s/%s: %+v",
		connID,
		familyNameIPv6,
		sysctlLeafAddrGenMode,
		journal,
	)
}

func assertJournalNoAddrGenMode(t *testing.T, path, connID string) {
	t.Helper()

	journal := readTestKernelPolicyJournal(t, path)
	for _, field := range journal.Fields {
		if field.ConnectionID == connID && field.Family == familyNameIPv6 &&
			field.Leaf == sysctlLeafAddrGenMode {
			t.Fatalf("journal retained restored field: %+v", field)
		}
	}
}

func readTestKernelPolicyJournal(t *testing.T, path string) ownedKernelJournal {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read journal %s: %v", path, err)
	}

	var journal ownedKernelJournal
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatalf("decode journal %s: %v", path, err)
	}

	return journal
}

func testJournalIO() JournalIO {
	return JournalIO{
		Read: os.ReadFile,
		Write: func(path string, content []byte, mode fs.FileMode) (bool, error) {
			if err := os.WriteFile(path, content, mode); err != nil {
				return false, err
			}

			return true, nil
		},
	}
}
