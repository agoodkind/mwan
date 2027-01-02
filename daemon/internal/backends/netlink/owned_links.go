package netlink

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/kernel/links"
)

// NewLinkBackend returns a Linux netlink-backed LinkBackend.
//
// Callstack: start > runtime > [netlink] > owned_links
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Returns a links.LinkBackend function that opens a host
//     OwnedLinkReconciler for the configured state file.
//
// Example:
//
//	"/run/mwan/links.json" -> OwnedLinkReconciler
func NewLinkBackend(journalIO JournalIO) links.LinkBackend {
	return func(stateFile string) (links.LinkReconciler, error) {
		rec, err := NewOwnedLinkReconciler(stateFile, journalIO)
		if err != nil {
			slog.Warn("netlink: open owned link reconciler failed", "path", stateFile, "err", err)

			return nil, fmt.Errorf("open owned link reconciler %s: %w", stateFile, err)
		}

		return rec, nil
	}
}
