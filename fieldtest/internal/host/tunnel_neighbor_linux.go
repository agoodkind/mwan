//go:build linux

package host

// A tunnel peer can stop answering ARP while
// its physical link stays up. MWAN-883 needs
// this outage to leave the port state intact.
// For example, nic1 can resume answering while
// nic0 keeps requesting the inner peer address.

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errARPDisabled = errors.New("the link already has ARP disabled")

// SuspendARP stops a link from answering ARP.
//
// The undo function restores ARP and announces
// the address while the link stays up.
//
// Example:
//
//	The tunnel peer on nic1 stops answering
//	requests for 203.0.113.1.
func (h *LinuxHost) SuspendARP(ctx context.Context, namespace, name string) (runner.Undo, error) {
	if err := ctx.Err(); err != nil {
		return nil, h.arpError("suspend ARP", name, err)
	}

	err := h.inNS(
		namespace,
		func() error {
			link, err := netlink.LinkByName(name)
			if err != nil {
				return h.arpError("find link", name, err)
			}

			if link.Attrs().RawFlags&unix.IFF_NOARP != 0 {
				return h.arpError("suspend ARP", name, errARPDisabled)
			}

			if err := netlink.LinkSetARPOff(link); err != nil {
				return h.arpError("disable ARP", name, err)
			}

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return func(restoreCtx context.Context) error {
		if err := restoreCtx.Err(); err != nil {
			return h.arpError("restore ARP", name, err)
		}

		return h.inNS(
			namespace,
			func() error {
				link, err := netlink.LinkByName(name)
				if err != nil {
					return h.arpError("find link", name, err)
				}

				if err := netlink.LinkSetARPOn(link); err != nil {
					return h.arpError("restore ARP", name, err)
				}

				return h.sendLinkGratuitousARP(link, link.Attrs().HardwareAddr)
			},
		)
	}, nil
}

// SendARPRequest asks for a peer address.
//
// Each attempt repeats the request so OVS
// keeps using the cached drop during an outage.
//
// Example:
//
//	The probe on nic0 requests the address of
//	the inner peer at 198.51.103.1 over VXLAN.
func (h *LinuxHost) SendARPRequest(
	ctx context.Context,
	namespace string,
	name string,
	source netip.Addr,
	target netip.Addr,
) error {
	if err := ctx.Err(); err != nil {
		return h.arpError("send ARP request", name, err)
	}

	return h.inNS(
		namespace,
		func() error {
			link, err := netlink.LinkByName(name)
			if err != nil {
				return h.arpError("find link", name, err)
			}

			protocol := bits.ReverseBytes16(etherTypeARP)
			socket, err := unix.Socket(
				unix.AF_PACKET,
				unix.SOCK_RAW|unix.SOCK_CLOEXEC,
				int(protocol),
			)
			if err != nil {
				return h.arpError("open ARP socket", name, err)
			}

			defer func() { _ = unix.Close(socket) }()

			dest := &unix.SockaddrLinklayer{
				Protocol: protocol,
				Ifindex:  link.Attrs().Index,
				Halen:    ethernetAddrLen,
				Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			}

			frame := buildGratuitousARPFrame(link.Attrs().HardwareAddr, source.AsSlice())
			copy(frame[garpFrameLen-ipv4AddrLen:], target.AsSlice())

			if err := unix.Sendto(socket, frame, 0, dest); err != nil {
				return h.arpError("send ARP request", name, err)
			}

			return nil
		},
	)
}

func (h *LinuxHost) arpError(operation, name string, err error) error {
	h.logger.Error("ARP operation failed", "operation", operation, "link", name, "err", err)

	return fmt.Errorf("%s on %s: %w", operation, name, err)
}
