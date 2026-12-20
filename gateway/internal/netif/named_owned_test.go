package netif

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/gateway/connectionid"
	"goodkind.io/mwan/gateway/interfaceintent"
)

func TestLinkMatchesConnection_KindNamed(t *testing.T) {
	t.Parallel()

	connection := interfaceintent.Connection{
		ID:    connectionid.ID("named-1"),
		Name:  "ovsbr0",
		Owner: interfaceintent.OwnerMWAN,
		Link:  &interfaceintent.Link{Kind: interfaceintent.KindNamed},
	}

	cases := []struct {
		name  string
		link  netlink.Link
		conn  interfaceintent.Connection
		match bool
	}{
		{
			name:  "matching name without alias",
			link:  &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0"}},
			conn:  connection,
			match: true,
		},
		{
			name: "matching name with unrelated alias",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "ovs-internal"},
			},
			conn:  connection,
			match: true,
		},
		{
			name: "matching name with same connection alias",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:named-1"},
			},
			conn:  connection,
			match: true,
		},
		{
			name:  "different name",
			link:  &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ovsbr1"}},
			conn:  connection,
			match: false,
		},
		{
			name: "mwan alias belonging to different connection",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:other-1"},
			},
			conn:  connection,
			match: false,
		},
		{
			name: "mwan alias when connection ID is empty",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:other-1"},
			},
			conn: interfaceintent.Connection{
				Name:  "ovsbr0",
				Owner: interfaceintent.OwnerMWAN,
				Link:  &interfaceintent.Link{Kind: interfaceintent.KindNamed},
			},
			match: false,
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				got := linkMatchesConnection(testCase.link, testCase.conn)
				if got != testCase.match {
					t.Fatalf("linkMatchesConnection = %v, want %v", got, testCase.match)
				}
			},
		)
	}
}

func TestReconcileLinkMACWriteAheadAndRollback(t *testing.T) {
	origApply := applyHardwareAddress
	t.Cleanup(func() {
		applyHardwareAddress = origApply
	})

	const (
		connectionID = "slave-1"
		initialMAC   = "02:00:5e:00:53:10"
		secondMAC    = "02:00:5e:00:53:20"
		thirdMAC     = "02:00:5e:00:53:30"
		fourthMAC    = "02:00:5e:00:53:40"
	)

	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "owned-links.json")
	reconciler := &OwnedLinkReconciler{
		statePath: statePath,
		bootID:    "boot-1",
		state: ownedLinkState{
			Virtuals: make(map[string]virtualRecord),
			Memberships: map[string]membershipRecord{
				connectionID: {
					SlaveMAC:    initialMAC,
					MasterName:  "br0",
					MasterBoot:  "boot-1",
					MasterIndex: 2,
				},
			},
		},
	}
	if err := reconciler.save(); err != nil {
		t.Fatalf("initial save: %v", err)
	}

	readDiskMAC := func() string {
		t.Helper()
		var persisted ownedLinkState
		if _, err := readOwnedJournal(statePath, &persisted); err != nil {
			t.Fatalf("readOwnedJournal: %v", err)
		}

		return persisted.Memberships[connectionID].SlaveMAC
	}

	parseMAC := func(raw string) net.HardwareAddr {
		t.Helper()
		parsed, err := net.ParseMAC(raw)
		if err != nil {
			t.Fatalf("ParseMAC(%q): %v", raw, err)
		}

		return parsed
	}

	var link netlink.Link = &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Index:        5,
			Name:         "slave0",
			HardwareAddr: parseMAC(initialMAC),
		},
	}

	// Write-ahead saves secondMAC to disk before applyHardwareAddress executes.
	observedDuringApply := ""
	applyHardwareAddress = func(target *netlink.Link, configured string) (bool, error) {
		observedDuringApply = readDiskMAC()
		*target = &netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{
				Index:        5,
				Name:         "slave0",
				HardwareAddr: parseMAC(configured),
			},
		}

		return true, nil
	}

	result := newOwnedLinkResult(connectionID, "slave0", OwnedLinkWaiting)
	if !reconciler.reconcileLinkMAC(connectionID, &link, secondMAC, &result) {
		t.Fatalf("reconcileLinkMAC success path failed: %+v", result)
	}

	if observedDuringApply != secondMAC {
		t.Fatalf(
			"disk SlaveMAC during applyHardwareAddress = %q, want %q",
			observedDuringApply,
			secondMAC,
		)
	}

	if got := readDiskMAC(); got != secondMAC {
		t.Fatalf("disk SlaveMAC after success = %q, want %q", got, secondMAC)
	}

	// Failure in applyHardwareAddress restores and re-saves the prior SlaveMAC.
	observedBeforeRollback := ""
	applyHardwareAddress = func(_ *netlink.Link, _ string) (bool, error) {
		observedBeforeRollback = readDiskMAC()

		return false, errors.New("kernel rejected hardware address")
	}

	result = newOwnedLinkResult(connectionID, "slave0", OwnedLinkWaiting)
	if reconciler.reconcileLinkMAC(connectionID, &link, thirdMAC, &result) {
		t.Fatal("reconcileLinkMAC returned true on applyHardwareAddress error")
	}

	if observedBeforeRollback != thirdMAC {
		t.Fatalf("disk SlaveMAC before rollback = %q, want %q", observedBeforeRollback, thirdMAC)
	}

	if result.Status != OwnedLinkFailed || result.Err == nil {
		t.Fatalf("result after rollback = %+v, want OwnedLinkFailed", result)
	}

	if got := reconciler.state.Memberships[connectionID].SlaveMAC; got != secondMAC {
		t.Fatalf("in-memory SlaveMAC after rollback = %q, want %q", got, secondMAC)
	}

	if got := readDiskMAC(); got != secondMAC {
		t.Fatalf("disk SlaveMAC after rollback = %q, want %q", got, secondMAC)
	}

	// A write-ahead save error prevents applyHardwareAddress from running.
	blockingPath := filepath.Join(t.TempDir(), "not-a-dir", "owned-links.json")
	if err := os.WriteFile(filepath.Dir(blockingPath), []byte("file"), 0o600); err != nil {
		t.Fatalf("create blocking file: %v", err)
	}

	reconciler.statePath = blockingPath
	applyHardwareAddress = func(_ *netlink.Link, _ string) (bool, error) {
		t.Fatal("applyHardwareAddress should not run when write-ahead save fails")

		return false, nil
	}

	result = newOwnedLinkResult(connectionID, "slave0", OwnedLinkWaiting)
	if reconciler.reconcileLinkMAC(connectionID, &link, fourthMAC, &result) {
		t.Fatal("reconcileLinkMAC returned true when write-ahead save failed")
	}

	if got := reconciler.state.Memberships[connectionID].SlaveMAC; got != secondMAC {
		t.Fatalf("in-memory SlaveMAC after failed save = %q, want %q", got, secondMAC)
	}
}
