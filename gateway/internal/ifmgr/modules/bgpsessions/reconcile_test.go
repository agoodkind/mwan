package bgpsessions

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/internal/bgp"
	"goodkind.io/mwan/gateway/internal/ifmgr"
)

func TestSessionTransportReadiness(t *testing.T) {
	origInterfaceByName := interfaceByName
	origLinkAddrList := linkAddrList
	t.Cleanup(func() {
		interfaceByName = origInterfaceByName
		linkAddrList = origLinkAddrList
	})

	log := slog.New(slog.DiscardHandler)
	v6Local := netip.MustParseAddr("2001:db8:1::1")
	v4Local := netip.MustParseAddr("192.0.2.1")

	t.Run(
		"absent interface returns empty transport",
		func(t *testing.T) {
			interfaceByName = func(string) (*net.Interface, error) {
				return nil, errors.New("no such network interface")
			}
			linkAddrList = func(int, int) ([]netlink.Addr, error) {
				t.Fatal("linkAddrList should not run for absent interface")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}
		},
	)

	t.Run(
		"down interface returns empty transport",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: 0}, nil
			}
			linkAddrList = func(int, int) ([]netlink.Addr, error) {
				t.Fatal("linkAddrList should not run for down interface")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}
		},
	)

	t.Run(
		"up interface without local address is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			linkAddrList = func(int, int) ([]netlink.Addr, error) {
				t.Fatal("linkAddrList should not run without local address")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"missing IPv6 local address waits",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			var gotFamily int
			linkAddrList = func(index int, family int) ([]netlink.Addr, error) {
				gotFamily = family
				if index != 7 {
					t.Fatalf("index = %d, want 7", index)
				}

				return []netlink.Addr{
					{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:1::2")}, Flags: 0},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" || gotFamily != unix.AF_INET6 {
				t.Fatalf(
					"sessionTransport = (%q, %v) family=%d, want (\"\", nil) AF_INET6",
					got,
					err,
					gotFamily,
				)
			}
		},
	)

	t.Run(
		"tentative IPv6 local address waits",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			linkAddrList = func(int, int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6Local.String()),
						},
						Flags: unix.IFA_F_TENTATIVE,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}
		},
	)

	t.Run(
		"usable IPv6 local address is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			linkAddrList = func(int, int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6Local.String()),
						},
						Flags: unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"usable IPv4 local address queries AF_INET",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 9, Name: name, Flags: net.FlagUp}, nil
			}
			var gotFamily int
			linkAddrList = func(index int, family int) ([]netlink.Addr, error) {
				gotFamily = family
				if index != 9 {
					t.Fatalf("index = %d, want 9", index)
				}

				return []netlink.Addr{
					{IPNet: &net.IPNet{IP: net.ParseIP(v4Local.String())}, Flags: 0},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v4Local},
				},
			)
			if err != nil || got != "index=9" || gotFamily != unix.AF_INET {
				t.Fatalf(
					"sessionTransport = (%q, %v) family=%d, want (\"index=9\", nil) AF_INET",
					got,
					err,
					gotFamily,
				)
			}
		},
	)

	t.Run(
		"address read failure returns error",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			linkAddrList = func(int, int) ([]netlink.Addr, error) {
				return nil, errors.New("netlink failed")
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: ifmgr.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err == nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want error", got, err)
			}
		},
	)
}
