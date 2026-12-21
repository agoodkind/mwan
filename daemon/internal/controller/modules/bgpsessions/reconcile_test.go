package bgpsessions

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
)

func TestSessionTransportReadiness(t *testing.T) {
	origInterfaceByName := interfaceByName
	origHostAddrList := hostAddrList
	t.Cleanup(func() {
		interfaceByName = origInterfaceByName
		hostAddrList = origHostAddrList
	})

	log := slog.New(slog.DiscardHandler)
	v6Local := netip.MustParseAddr("2001:db8:1::1")
	v6LinkLocal := netip.MustParseAddr("fe80::1")
	v4Local := netip.MustParseAddr("192.0.2.1")
	v4LinkLocal := netip.MustParseAddr("169.254.10.1")

	t.Run(
		"absent interface returns empty transport",
		func(t *testing.T) {
			interfaceByName = func(string) (*net.Interface, error) {
				return nil, errors.New("no such network interface")
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				t.Fatal("hostAddrList should not run for absent interface")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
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
			hostAddrList = func(int) ([]netlink.Addr, error) {
				t.Fatal("hostAddrList should not run for down interface")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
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
			hostAddrList = func(int) ([]netlink.Addr, error) {
				t.Fatal("hostAddrList should not run without local address")

				return nil, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"missing IPv6 local address waits and warns",
		func(t *testing.T) {
			var logBuf bytes.Buffer
			warnLog := slog.New(
				slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}),
			)
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			var gotFamily int
			hostAddrList = func(family int) ([]netlink.Addr, error) {
				gotFamily = family

				return []netlink.Addr{
					{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:1::2")}, Flags: 0},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				warnLog,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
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

			if !strings.Contains(logBuf.String(), "level=WARN") ||
				!strings.Contains(logBuf.String(), "session local address not ready") {
				t.Fatalf("expected WARN log for missing local address, got %q", logBuf.String())
			}
		},
	)

	t.Run(
		"tentative IPv6 local address waits and warns",
		func(t *testing.T) {
			var logBuf bytes.Buffer
			warnLog := slog.New(
				slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}),
			)
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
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
				warnLog,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}

			if !strings.Contains(logBuf.String(), "level=WARN") ||
				!strings.Contains(logBuf.String(), "session local address not ready") {
				t.Fatalf("expected WARN log for tentative local address, got %q", logBuf.String())
			}
		},
	)

	t.Run(
		"usable IPv6 local address on another local interface is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6Local.String()),
						},
						LinkIndex: 1,
						Flags:     unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"link-local IPv6 address on another interface waits and warns",
		func(t *testing.T) {
			var logBuf bytes.Buffer
			warnLog := slog.New(
				slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}),
			)
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6LinkLocal.String()),
						},
						LinkIndex: 3,
						Flags:     unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				warnLog,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6LinkLocal},
				},
			)
			if err != nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"\", nil)", got, err)
			}

			if !strings.Contains(logBuf.String(), "level=WARN") ||
				!strings.Contains(logBuf.String(), "session local address not ready") {
				t.Fatalf(
					"expected WARN log for foreign link-local address, got %q",
					logBuf.String(),
				)
			}
		},
	)

	t.Run(
		"link-local IPv6 address on matching interface is ready",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 7, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet: &net.IPNet{
							IP: net.ParseIP(v6LinkLocal.String()),
						},
						LinkIndex: 7,
						Flags:     unix.IFA_F_PERMANENT,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6LinkLocal},
				},
			)
			if err != nil || got != "index=7" {
				t.Fatalf("sessionTransport = (%q, %v), want (\"index=7\", nil)", got, err)
			}
		},
	)

	t.Run(
		"link-local IPv4 address requires matching interface index",
		func(t *testing.T) {
			interfaceByName = func(name string) (*net.Interface, error) {
				return &net.Interface{Index: 9, Name: name, Flags: net.FlagUp}, nil
			}
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet:     &net.IPNet{IP: net.ParseIP(v4LinkLocal.String())},
						LinkIndex: 2,
						Flags:     0,
					},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v4LinkLocal},
				},
			)
			if err != nil || got != "" {
				t.Fatalf(
					"sessionTransport foreign IPv4 link-local = (%q, %v), want (\"\", nil)",
					got,
					err,
				)
			}

			hostAddrList = func(int) ([]netlink.Addr, error) {
				return []netlink.Addr{
					{
						IPNet:     &net.IPNet{IP: net.ParseIP(v4LinkLocal.String())},
						LinkIndex: 9,
						Flags:     0,
					},
				}, nil
			}

			got, err = sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v4LinkLocal},
				},
			)
			if err != nil || got != "index=9" {
				t.Fatalf(
					"sessionTransport matching IPv4 link-local = (%q, %v), want (\"index=9\", nil)",
					got,
					err,
				)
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
			hostAddrList = func(family int) ([]netlink.Addr, error) {
				gotFamily = family

				return []netlink.Addr{
					{IPNet: &net.IPNet{IP: net.ParseIP(v4Local.String())}, Flags: 0},
				}, nil
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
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
			hostAddrList = func(int) ([]netlink.Addr, error) {
				return nil, errors.New("netlink failed")
			}

			got, err := sessionTransport(
				t.Context(),
				log,
				Session{
					WANRef: controller.WANRef{Iface: "ovsbr0"},
					Config: bgp.SessionConfig{LocalAddress: v6Local},
				},
			)
			if err == nil || got != "" {
				t.Fatalf("sessionTransport = (%q, %v), want error", got, err)
			}
		},
	)
}
