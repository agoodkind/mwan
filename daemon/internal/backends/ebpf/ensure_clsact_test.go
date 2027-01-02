//go:build linux

package ebpf

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestEnsureClsactWithReplacesIngress(t *testing.T) {
	t.Parallel()

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 7, Name: "trap-isp-e"}}
	ingress := &netlink.Ingress{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: 7,
			Handle:    netlink.MakeHandle(clsactMajorHandle, 0),
			Parent:    netlink.HANDLE_INGRESS,
		},
	}

	deletedIngress := false
	addedClsact := false

	ops := qdiscOps{
		list: func(netlink.Link) ([]netlink.Qdisc, error) {
			return []netlink.Qdisc{ingress}, nil
		},
		del: func(qdisc netlink.Qdisc) error {
			if qdisc.Type() != ingressQdiscType {
				t.Fatalf("unexpected qdisc deleted: %s", qdisc.Type())
			}

			deletedIngress = true

			return nil
		},
		add: func(qdisc netlink.Qdisc) error {
			if !deletedIngress {
				t.Fatal("clsact added before ingress was removed")
			}

			if qdisc.Type() != clsactQdiscType {
				t.Fatalf("unexpected qdisc added: %s", qdisc.Type())
			}

			addedClsact = true

			return nil
		},
	}

	if err := ensureClsactWith(link, ops); err != nil {
		t.Fatalf("ensureClsactWith returned unexpected error: %v", err)
	}

	if !deletedIngress || !addedClsact {
		t.Fatalf("expected delete=%v add=%v to both be true", deletedIngress, addedClsact)
	}
}

func TestEnsureClsactWithIgnoresMissingIngressAndConcurrentClsact(t *testing.T) {
	t.Parallel()

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 9, Name: "trap-isp-i"}}
	ingress := &netlink.Ingress{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 9},
	}
	clsact := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 9},
	}

	listCalls := 0
	ops := qdiscOps{
		list: func(netlink.Link) ([]netlink.Qdisc, error) {
			listCalls++
			if listCalls == 1 {
				return []netlink.Qdisc{ingress}, nil
			}

			return []netlink.Qdisc{clsact}, nil
		},
		del: func(netlink.Qdisc) error {
			return unix.ENOENT
		},
		add: func(netlink.Qdisc) error {
			return unix.EEXIST
		},
	}

	if err := ensureClsactWith(link, ops); err != nil {
		t.Fatalf("ensureClsactWith returned unexpected error: %v", err)
	}

	if listCalls != 2 {
		t.Fatalf("expected 2 list calls, got %d", listCalls)
	}
}

func TestEnsureClsactWithReturnsDeleteError(t *testing.T) {
	t.Parallel()

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "trap-isp-e"}}
	ingress := &netlink.Ingress{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: 11},
	}

	ops := qdiscOps{
		list: func(netlink.Link) ([]netlink.Qdisc, error) {
			return []netlink.Qdisc{ingress}, nil
		},
		del: func(netlink.Qdisc) error {
			return unix.EPERM
		},
		add: func(netlink.Qdisc) error {
			t.Fatal("add should not run when ingress delete fails")

			return nil
		},
	}

	err := ensureClsactWith(link, ops)
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("expected EPERM error, got %v", err)
	}
}
