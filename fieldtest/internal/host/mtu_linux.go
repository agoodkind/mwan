//go:build linux

package host

// A test can verify the frame size only in
// the namespace that owns the physical link.
// For example, the probe sets nic0 to 1500.

import (
	"fmt"
	"log/slog"
	"net"
)

// LinkMTU reads the current device MTU.
//
// The result reflects the kernel setting inside
// the test namespace after the runner configures it.
//
// Example:
//
//	The test uses nic0's MTU to prepare the card.
func (h *LinuxHost) LinkMTU(namespace, link string) (int, error) {
	var mtu int

	err := h.inNS(
		namespace,
		func() error {
			iface, err := net.InterfaceByName(link)
			if err != nil {
				slog.Error("read test interface failed", "link", link, "err", err)

				return fmt.Errorf("read interface %s: %w", link, err)
			}

			mtu = iface.MTU

			return nil
		},
	)

	return mtu, err
}
