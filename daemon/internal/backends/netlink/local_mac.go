//go:build linux

package netlink

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const ethernetMACLen = 6

var errLocalMACMissing = errors.New("connection lacks a resolved local hardware address")

// LinkMACEvent records a Linux link notification relevant to local MAC
// tracking.
type LinkMACEvent struct {
	MsgType   uint16
	IfaceName string
	MAC       string
}

// LookupLocalMAC reads the hardware address of ifaceName via netlink.
//
// What it does:
//  1. Queries the kernel for ifaceName through netlink.
//  2. Returns the interface hardware address or an error
//     when lookup fails.
//
// Example:
//
//	"eth0" -> 02:00:00:00:00:01
func LookupLocalMAC(ifaceName string) (net.HardwareAddr, error) {
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		slog.Warn("Local interface lookup failed", "iface", ifaceName, "err", err)

		return nil, fmt.Errorf("lookup link %q: %w", ifaceName, err)
	}

	attrs := link.Attrs()
	if attrs == nil {
		return nil, errLocalMACMissing
	}

	return bytes.Clone(attrs.HardwareAddr), nil
}

// LinkUpdateToEvent converts a netlink link update into a LinkMACEvent.
//
// What it does:
//  1. Filters updates to RTM_NEWLINK and RTM_DELLINK.
//  2. Extracts the interface name and hardware address.
//
// Example:
//
//	RTM_NEWLINK for eth0 -> LinkMACEvent, true
func LinkUpdateToEvent(update netlink.LinkUpdate) (LinkMACEvent, bool) {
	var zero LinkMACEvent

	if update.Header.Type != unix.RTM_NEWLINK && update.Header.Type != unix.RTM_DELLINK {
		return zero, false
	}

	attrs := update.Attrs()
	if attrs == nil || attrs.Name == "" {
		return zero, false
	}

	mac := ""
	if isUsableMAC(attrs.HardwareAddr) {
		mac = strings.ToLower(attrs.HardwareAddr.String())
	}

	return LinkMACEvent{
		MsgType:   update.Header.Type,
		IfaceName: attrs.Name,
		MAC:       mac,
	}, true
}

func isUsableMAC(mac net.HardwareAddr) bool {
	if len(mac) != ethernetMACLen {
		return false
	}

	for _, octet := range mac {
		if octet != 0 {
			return true
		}
	}

	return false
}
