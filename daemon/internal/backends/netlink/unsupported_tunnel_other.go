//go:build !linux

package netlink

import "github.com/vishvananda/netlink"

func modifyTunnel(*netlink.Sittun) error {
	return netlink.ErrNotImplemented
}
