//go:build linux && netns

package bgpsessions

// Link-local unicast BGP source addresses require assignment on the session's
// own network interface, while global unicast BGP source addresses remain
// usable across interfaces on the same Linux host.
//
// Example:
//
//	bgp-link0 has fe80::55/64 and 2001:db8:55::1/128
//	session on bgp-link1 with local-address fe80::55 waits until bgp-link1 gets fe80::55/64
//	session on bgp-link1 with local-address 2001:db8:55::1 starts immediately

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
)

func TestSessionTransportLinkLocalScopeNetns(t *testing.T) {
	const (
		childEnv      = "MWAN_BGP_LINKLOCAL_SCOPE_CHILD"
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
			t.Fatalf("isolated BGP link-local scope test: %v: %s", err, output)
		}

		return
	}

	addUpDummy := func(name string) netlink.Link {
		t.Helper()
		if err := netlink.LinkAdd(&netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{Name: name},
		}); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}

		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("lookup %s: %v", name, err)
		}

		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("raise %s: %v", name, err)
		}

		return link
	}

	assignNoDAD := func(link netlink.Link, cidr string) {
		t.Helper()
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", cidr, err)
		}

		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("assign %s on %s: %v", cidr, link.Attrs().Name, err)
		}
	}

	otherLink := addUpDummy("bgp-link0")
	sessionLink := addUpDummy("bgp-link1")

	assignNoDAD(otherLink, "fe80::55/64")
	assignNoDAD(otherLink, "2001:db8:55::1/128")

	log := slog.New(slog.DiscardHandler)
	linkLocal := netip.MustParseAddr("fe80::55")
	global := netip.MustParseAddr("2001:db8:55::1")
	wantTransport := fmt.Sprintf("index=%d", sessionLink.Attrs().Index)

	got, err := sessionTransport(
		t.Context(),
		log,
		Session{
			WANRef: controller.WANRef{Iface: "bgp-link1"},
			Config: bgp.SessionConfig{LocalAddress: linkLocal},
		},
	)
	if err != nil || got != "" {
		t.Fatalf("foreign link-local sessionTransport = (%q, %v), want (\"\", nil)", got, err)
	}

	got, err = sessionTransport(
		t.Context(),
		log,
		Session{
			WANRef: controller.WANRef{Iface: "bgp-link1"},
			Config: bgp.SessionConfig{LocalAddress: global},
		},
	)
	if err != nil || got != wantTransport {
		t.Fatalf(
			"host-scoped global sessionTransport = (%q, %v), want (%q, nil)",
			got,
			err,
			wantTransport,
		)
	}

	assignNoDAD(sessionLink, "fe80::55/64")
	got, err = sessionTransport(
		t.Context(),
		log,
		Session{
			WANRef: controller.WANRef{Iface: "bgp-link1"},
			Config: bgp.SessionConfig{LocalAddress: linkLocal},
		},
	)
	if err != nil || got != wantTransport {
		t.Fatalf(
			"matching link-local sessionTransport = (%q, %v), want (%q, nil)",
			got,
			err,
			wantTransport,
		)
	}
}
