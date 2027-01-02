//go:build netns

package netlink

// Real-kernel netns tests for policy rule FRA_PROTOCOL ownership and
// RTM_NEWNEIGH (NTF_USE) neighbor probing.
//
// Example:
//
//	A foreign policy rule at priority 2100 remains untouched when MWAN
//	reconciles or removes its own rule at priority 2100.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"goodkind.io/mwan/core/netstate"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestReconcileRulesPreservesForeignProtocolAtSamePriority(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}

	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const managedPrio = 2100
	const foreignTable = 211
	const ownedTableA = 212
	const ownedTableB = 213

	foreign := netlink.NewRule()
	foreign.Family = netlink.FAMILY_V6
	foreign.Priority = managedPrio
	foreign.Table = foreignTable
	foreign.Protocol = unix.RTPROT_STATIC
	if err := netlink.RuleAdd(foreign); err != nil {
		t.Fatalf("add foreign rule: %v", err)
	}

	wantA := netstate.DesiredRule{
		Family:   "inet6",
		Priority: managedPrio,
		Mark:     0x10,
		TableID:  ownedTableA,
	}
	err := ReconcileRules(ctx, log, []netstate.DesiredRule{wantA})
	if !errors.Is(err, errForeignRuleConflict) {
		t.Fatalf("ReconcileRules err = %v, want %v", err, errForeignRuleConflict)
	}

	assertRuleState := func(wantForeign, wantA, wantB bool) {
		t.Helper()
		rules, listErr := listRulesNetlink(log, "inet6")
		if listErr != nil {
			t.Fatalf("listRulesNetlink: %v", listErr)
		}

		var gotForeign, gotA, gotB bool
		for _, rule := range rules {
			if rule.Priority != managedPrio {
				continue
			}

			switch {
			case rule.Protocol == unix.RTPROT_STATIC && rule.TableID == foreignTable:
				gotForeign = true
			case rule.Protocol == netstate.OwnedRuleProtocol && rule.TableID == ownedTableA:
				gotA = true
			case rule.Protocol == netstate.OwnedRuleProtocol && rule.TableID == ownedTableB:
				gotB = true
			}
		}

		if gotForeign != wantForeign || gotA != wantA || gotB != wantB {
			t.Fatalf(
				"priority %d rules: foreign=%t (want %t), ownedA=%t (want %t), ownedB=%t (want %t)",
				managedPrio,
				gotForeign,
				wantForeign,
				gotA,
				wantA,
				gotB,
				wantB,
			)
		}
	}

	assertRuleState(true, true, false)

	wantB := netstate.DesiredRule{
		Family:   "inet6",
		Priority: managedPrio,
		Mark:     0x20,
		TableID:  ownedTableB,
	}
	err = ReconcileRulesAtPriority(ctx, log, "inet6", managedPrio, []netstate.DesiredRule{wantB})
	if !errors.Is(err, errForeignRuleConflict) {
		t.Fatalf("ReconcileRulesAtPriority err = %v, want %v", err, errForeignRuleConflict)
	}
	assertRuleState(true, false, true)

	err = RemoveRuleAtPriority(ctx, log, "inet6", managedPrio)
	if !errors.Is(err, errForeignRuleConflict) {
		t.Fatalf("RemoveRuleAtPriority err = %v, want %v", err, errForeignRuleConflict)
	}
	assertRuleState(true, false, false)
}

func TestProbeNeighborResolvesViaNetlinkNTFUse(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hostNS, err := netns.Get()
	if err != nil {
		t.Fatalf("netns.Get: %v", err)
	}
	defer func() { _ = hostNS.Close() }()

	peerNS, err := netns.New()
	if err != nil {
		t.Fatalf("netns.New: %v", err)
	}
	defer func() { _ = peerNS.Close() }()

	if err := netns.Set(hostNS); err != nil {
		t.Fatalf("netns.Set(hostNS): %v", err)
	}

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "probe-a"},
		PeerName:  "probe-b",
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("LinkAdd veth: %v", err)
	}

	linkA, err := netlink.LinkByName("probe-a")
	if err != nil {
		t.Fatalf("LinkByName probe-a: %v", err)
	}

	linkB, err := netlink.LinkByName("probe-b")
	if err != nil {
		t.Fatalf("LinkByName probe-b: %v", err)
	}

	peerMAC := linkB.Attrs().HardwareAddr.String()

	if err := netlink.LinkSetNsFd(linkB, int(peerNS)); err != nil {
		t.Fatalf("LinkSetNsFd probe-b: %v", err)
	}

	disableDAD := func(name string) {
		t.Helper()
		path := "/proc/sys/net/ipv6/conf/" + name + "/accept_dad"
		if writeErr := os.WriteFile(path, []byte("0\n"), 0o600); writeErr != nil {
			t.Fatalf("disable DAD on %s: %v", name, writeErr)
		}
	}
	disableDAD("probe-a")

	addAddr := func(link netlink.Link, cidr string) {
		t.Helper()
		addr, parseErr := netlink.ParseAddr(cidr)
		if parseErr != nil {
			t.Fatalf("ParseAddr(%s): %v", cidr, parseErr)
		}
		if addr.IP.To4() == nil {
			addr.Flags = unix.IFA_F_NODAD
		}
		if addErr := netlink.AddrAdd(link, addr); addErr != nil {
			t.Fatalf("AddrAdd(%s): %v", cidr, addErr)
		}
	}

	if err := netlink.LinkSetUp(linkA); err != nil {
		t.Fatalf("LinkSetUp probe-a: %v", err)
	}

	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("netns.Set(peerNS): %v", err)
	}

	peerLink, err := netlink.LinkByName("probe-b")
	if err != nil {
		t.Fatalf("LinkByName probe-b in peerNS: %v", err)
	}
	disableDAD("probe-b")

	if err := netlink.LinkSetUp(peerLink); err != nil {
		t.Fatalf("LinkSetUp probe-b: %v", err)
	}
	addAddr(peerLink, "192.0.2.2/24")
	addAddr(peerLink, "2001:db8:99::2/64")

	if err := netns.Set(hostNS); err != nil {
		t.Fatalf("netns.Set(hostNS) restore: %v", err)
	}
	addAddr(linkA, "192.0.2.1/24")
	addAddr(linkA, "2001:db8:99::1/64")

	for _, tc := range []struct {
		name   string
		family int
		target netip.Addr
	}{
		{name: "ipv4", family: unix.AF_INET, target: netip.MustParseAddr("192.0.2.2")},
		{name: "ipv6", family: unix.AF_INET6, target: netip.MustParseAddr("2001:db8:99::2")},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()

				updates := make(chan netlink.NeighUpdate, 32)
				done := make(chan struct{})
				defer close(done)
				if err := netlink.NeighSubscribe(updates, done); err != nil {
					t.Fatalf("NeighSubscribe: %v", err)
				}

				if err := ProbeNeighbor(
					ctx,
					"probe-a",
					linkA.Attrs().Index,
					tc.target,
				); err != nil {
					t.Fatalf("ProbeNeighbor(%s): %v", tc.target, err)
				}

				waitResolved := func() {
					t.Helper()
					checkCurrent := func() bool {
						current, listErr := NeighList(linkA.Attrs().Index, tc.family)
						if listErr != nil {
							return false
						}
						for _, entry := range current {
							if !entry.IP.Equal(net.IP(tc.target.AsSlice())) {
								continue
							}
							if ResolvedNeighborMAC(entry.HardwareAddr, entry.State) == peerMAC {
								return true
							}
						}
						return false
					}
					if checkCurrent() {
						return
					}
					for {
						select {
						case <-ctx.Done():
							t.Fatalf("timed out waiting for %s neighbor resolution", tc.target)
						case update := <-updates:
							if update.LinkIndex != linkA.Attrs().Index ||
								update.Family != tc.family {
								continue
							}
							if !update.IP.Equal(net.IP(tc.target.AsSlice())) {
								continue
							}
							if mac := ResolvedNeighborMAC(
								update.HardwareAddr,
								update.State,
							); mac == peerMAC {
								return
							}
						}
					}
				}

				waitResolved()

				// Probing an already-resolved neighbor must succeed and preserve its MAC.
				if err := ProbeNeighbor(
					ctx,
					"probe-a",
					linkA.Attrs().Index,
					tc.target,
				); err != nil {
					t.Fatalf("second ProbeNeighbor(%s): %v", tc.target, err)
				}

				neighbors, err := NeighList(linkA.Attrs().Index, tc.family)
				if err != nil {
					t.Fatalf("NeighList: %v", err)
				}

				found := false
				for _, neigh := range neighbors {
					if neigh.IP.Equal(net.IP(tc.target.AsSlice())) &&
						ResolvedNeighborMAC(neigh.HardwareAddr, neigh.State) == peerMAC {
						found = true
					}
				}

				if !found {
					t.Fatalf(
						"resolved neighbor %s with MAC %s disappeared after second probe",
						tc.target,
						peerMAC,
					)
				}
			},
		)
	}
}
