//go:build linux && netns

package netif

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/connectionid"
	"goodkind.io/mwan/gateway/interfaceintent"
)

func TestOwnedLinkNamedAppliesHardwareAddressBeforeBridgeMembership(t *testing.T) {
	const (
		childEnv      = "MWAN_NAMED_MAC_BRIDGE_CHILD"
		childDeadline = 15 * time.Second
	)
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}

		childCtx, cancel := context.WithTimeout(t.Context(), childDeadline)
		defer cancel()
		child := exec.CommandContext(childCtx, os.Args[0], "-test.run=^"+t.Name()+"$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated named link MAC/bridge test: %v: %s", err, output)
		}

		return
	}

	const (
		bridgeName    = "br-mac-test"
		slaveName     = "named-slave0"
		configuredMAC = "02:00:5e:00:53:77"
		updatedMAC    = "02:00:5e:00:53:88"
	)

	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: slaveName},
	}); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(t.TempDir(), "owned-links.json")
	reconciler, err := NewOwnedLinkReconciler(statePath)
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bridgeConn := interfaceintent.Connection{
		ID:    connectionid.ID("br-id"),
		Name:  bridgeName,
		Owner: interfaceintent.OwnerMWAN,
		Link:  &interfaceintent.Link{Kind: interfaceintent.KindBridge},
	}
	slaveConn := interfaceintent.Connection{
		ID:    connectionid.ID("slave-id"),
		Name:  slaveName,
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind:            interfaceintent.KindNamed,
			HardwareAddress: configuredMAC,
			BridgeMaster:    bridgeName,
		},
	}

	results, err := reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile initial: %v", err)
	}

	for _, res := range results {
		if res.Status != OwnedLinkReady {
			t.Fatalf("initial result %+v, want OwnedLinkReady", res)
		}
	}

	slaveLink, err := netlink.LinkByName(slaveName)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.EqualFold(slaveLink.Attrs().HardwareAddr.String(), configuredMAC) {
		t.Fatalf("kernel MAC = %s, want %s", slaveLink.Attrs().HardwareAddr, configuredMAC)
	}

	record, ok := reconciler.state.Memberships["slave-id"]
	if !ok || !strings.EqualFold(record.SlaveMAC, configuredMAC) {
		t.Fatalf("recorded membership = %+v (ok=%t), want SlaveMAC %s", record, ok, configuredMAC)
	}

	// Changing HardwareAddress while already attached updates the recorded SlaveMAC.
	slaveConn.Link.HardwareAddress = updatedMAC
	results, err = reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile MAC update: %v", err)
	}

	for _, res := range results {
		if res.Status != OwnedLinkReady {
			t.Fatalf("MAC update result %+v, want OwnedLinkReady", res)
		}
	}

	record, ok = reconciler.state.Memberships["slave-id"]
	if !ok || !strings.EqualFold(record.SlaveMAC, updatedMAC) {
		t.Fatalf("updated membership = %+v (ok=%t), want SlaveMAC %s", record, ok, updatedMAC)
	}

	// Removing BridgeMaster detaches the slave using the recorded SlaveMAC.
	slaveConn.Link.BridgeMaster = ""
	results, err = reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile detach: %v", err)
	}

	for _, res := range results {
		if res.Status != OwnedLinkReady {
			t.Fatalf("detach result %+v, want OwnedLinkReady", res)
		}
	}

	detachedLink, err := netlink.LinkByName(slaveName)
	if err != nil {
		t.Fatal(err)
	}

	if detachedLink.Attrs().MasterIndex != 0 {
		t.Fatalf("detached slave MasterIndex = %d, want 0", detachedLink.Attrs().MasterIndex)
	}
}
