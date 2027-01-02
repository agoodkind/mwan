//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const linkDumpMaxAttempts = 5

func listLinks() ([]netlink.Link, error) {
	var lastErr error

	for range linkDumpMaxAttempts {
		links, err := netlink.LinkList()
		if err == nil {
			return links, nil
		}

		if !errors.Is(err, netlink.ErrDumpInterrupted) && !errors.Is(err, unix.EINTR) {
			slog.Warn("ebpf: netlink LinkList failed", "err", err)

			return nil, fmt.Errorf("netlink LinkList: %w", err)
		}

		lastErr = err
	}

	slog.Warn(
		"ebpf: netlink LinkList exhausted retries",
		"attempts",
		linkDumpMaxAttempts,
		"err",
		lastErr,
	)

	return nil, fmt.Errorf(
		"netlink LinkList exhausted %d attempts: %w",
		linkDumpMaxAttempts,
		lastErr,
	)
}
