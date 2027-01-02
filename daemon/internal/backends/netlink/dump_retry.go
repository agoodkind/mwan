package netlink

// Netlink dump requests can fail transiently when kernel tables mutate mid-dump
// (NLM_F_DUMP_INTR, exposed as netlink.ErrDumpInterrupted) or when a signal
// interrupts the syscall (EINTR). These helpers retry transient dump errors
// up to a bounded attempt limit and return non-transient errors immediately.
//
// Example:
//
//	Input:  netlink.LinkList interrupted once by a concurrent interface change
//	Output: complete link slice returned on the second attempt

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const netlinkDumpMaxAttempts = 5

func isTransientNetlinkDumpError(err error) bool {
	return errors.Is(err, netlink.ErrDumpInterrupted) || errors.Is(err, unix.EINTR)
}

func retryNetlinkDump(dump func() error) error {
	var lastErr error

	for attempt := range netlinkDumpMaxAttempts {
		err := dump()
		if err == nil {
			return nil
		}

		if !isTransientNetlinkDumpError(err) {
			slog.Warn("netif: netlink dump failed", "attempt", attempt+1, "err", err)

			return fmt.Errorf("netlink dump: %w", err)
		}

		lastErr = err
	}

	slog.Warn("netif: dump exhausted", "attempts", netlinkDumpMaxAttempts, "err", lastErr)

	return fmt.Errorf("netlink dump exhausted %d attempts: %w", netlinkDumpMaxAttempts, lastErr)
}

// LinkList returns all kernel links, retrying transient netlink dump
// interruptions and EINTR errors up to a bounded number of attempts.
//
// Example:
//
//	Input:  kernel link table mutating during interface reconciliation
//	Output: complete slice of netlink.Link entries or wrapped error
func LinkList() ([]netlink.Link, error) {
	var links []netlink.Link

	dump := func() error {
		var err error
		links, err = netlink.LinkList()
		if err != nil {
			slog.Warn("netif: netlink LinkList attempt failed", "err", err)

			return fmt.Errorf("netlink LinkList: %w", err)
		}

		return nil
	}

	if err := retryNetlinkDump(dump); err != nil {
		return nil, err
	}

	return links, nil
}

// AddrList returns kernel addresses for link and family, retrying transient
// netlink dump interruptions and EINTR errors up to a bounded number of
// attempts.
//
// Example:
//
//	Input:  WAN link enwan0 and IPv6 family during address reconfiguration
//	Output: complete slice of netlink.Addr entries or wrapped error
func AddrList(link netlink.Link, family int) ([]netlink.Addr, error) {
	var addrs []netlink.Addr

	dump := func() error {
		var err error
		addrs, err = netlink.AddrList(link, family)
		if err != nil {
			slog.Warn("netif: netlink AddrList attempt failed", "family", family, "err", err)

			return fmt.Errorf("netlink AddrList: %w", err)
		}

		return nil
	}

	if err := retryNetlinkDump(dump); err != nil {
		return nil, err
	}

	return addrs, nil
}

// RouteListFiltered returns kernel routes matching filter and filterMask for
// family, retrying transient netlink dump interruptions and EINTR errors up
// to a bounded number of attempts.
//
// Example:
//
//	Input:  IPv6 family with routing table filter during BGP route churn
//	Output: complete slice of netlink.Route entries or wrapped error
func RouteListFiltered(
	family int,
	filter *netlink.Route,
	filterMask uint64,
) ([]netlink.Route, error) {
	var routes []netlink.Route

	dump := func() error {
		var err error
		routes, err = netlink.RouteListFiltered(family, filter, filterMask)
		if err != nil {
			slog.Warn("netif: RouteListFiltered failed", "family", family, "err", err)

			return fmt.Errorf("netlink RouteListFiltered: %w", err)
		}

		return nil
	}

	if err := retryNetlinkDump(dump); err != nil {
		return nil, err
	}

	return routes, nil
}

// RuleList returns kernel policy routing rules for family, retrying transient
// netlink dump interruptions and EINTR errors up to a bounded number of
// attempts.
//
// Example:
//
//	Input:  IPv4 family during policy rule reconciliation
//	Output: complete slice of netlink.Rule entries or wrapped error
func RuleList(family int) ([]netlink.Rule, error) {
	var rules []netlink.Rule

	dump := func() error {
		var err error
		rules, err = netlink.RuleList(family)
		if err != nil {
			slog.Warn("netif: netlink RuleList attempt failed", "family", family, "err", err)

			return fmt.Errorf("netlink RuleList: %w", err)
		}

		return nil
	}

	if err := retryNetlinkDump(dump); err != nil {
		return nil, err
	}

	return rules, nil
}

// NeighList returns kernel neighbor or bridge FDB entries for linkIndex and
// family, retrying transient netlink dump interruptions and EINTR errors up
// to a bounded number of attempts.
//
// Example:
//
//	Input:  bridge port index and AF_BRIDGE family during FDB inspection
//	Output: complete slice of netlink.Neigh entries or wrapped error
func NeighList(linkIndex int, family int) ([]netlink.Neigh, error) {
	var neighbors []netlink.Neigh

	dump := func() error {
		var err error
		neighbors, err = netlink.NeighList(linkIndex, family)
		if err != nil {
			slog.Warn("netif: netlink NeighList attempt failed", "family", family, "err", err)

			return fmt.Errorf("netlink NeighList: %w", err)
		}

		return nil
	}

	if err := retryNetlinkDump(dump); err != nil {
		return nil, err
	}

	return neighbors, nil
}
