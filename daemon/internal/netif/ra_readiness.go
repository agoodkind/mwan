package netif

// Raw ICMPv6 Router Advertisement sockets bind the interface IPv6 link-local
// address (fe80::/10). Immediately after carrier up, Linux marks the address
// tentative during Duplicate Address Detection (DAD) and rejects bind with
// EADDRNOTAVAIL. These helpers wait for a usable link-local address using
// Monitor netlink address events instead of sleeping or polling.
//
// Example:
//
//	Input:  enwan0 reports EADDRNOTAVAIL while fe80::1 is tentative
//	Output: OpenRAClientWhenReady waits for EvAddrAdded without IFAFTentative
//	        and opens RAClient cleanly once DAD finishes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func isUsableLinkLocalAddr(addr netip.Addr, flags int) bool {
	if !addr.Is6() || !addr.IsLinkLocalUnicast() {
		return false
	}

	return flags&(IFAFTentative|IFAFDADFailed) == 0
}

func cidrHasUsableLinkLocal(cidr string, flags int) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}

	return isUsableLinkLocalAddr(prefix.Addr().Unmap(), flags)
}

func eventHasUsableLinkLocal(event Event) bool {
	if event.Kind == EvAddrAdded {
		return cidrHasUsableLinkLocal(event.CIDR, event.Flags)
	}

	if event.Kind != EvResync || event.Snapshot == nil {
		return false
	}

	for _, address := range event.Snapshot.Addresses {
		if cidrHasUsableLinkLocal(address.CIDR, address.Flags) {
			return true
		}
	}

	return false
}

func hasUsableLinkLocalAddr(iface string) bool {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false
	}

	addrs, err := AddrList(link, unix.AF_INET6)
	if err != nil {
		return false
	}

	for _, addr := range addrs {
		if addr.IPNet == nil {
			continue
		}

		ip, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}

		if isUsableLinkLocalAddr(ip.Unmap(), addr.Flags) {
			return true
		}
	}

	return false
}

func isLinkLocalUnavailableError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV) {
		return true
	}

	message := strings.ToLower(err.Error())

	return strings.Contains(message, "link-local") ||
		strings.Contains(message, "no ipv6") ||
		strings.Contains(message, "no such network interface")
}

func waitLinkLocalFromEvents(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	events <-chan Event,
) error {
	for {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			log.WarnContext(ctx, "ra: link-local wait canceled", "iface", iface, "err", err)

			return fmt.Errorf("wait for IPv6 link-local on %s: %w", iface, err)
		case event, ok := <-events:
			if !ok {
				err := ctx.Err()
				log.WarnContext(ctx, "ra: monitor closed", "iface", iface, "err", err)

				return fmt.Errorf("wait for IPv6 link-local on %s: %w", iface, err)
			}

			if eventHasUsableLinkLocal(event) {
				return nil
			}
		}
	}
}

func waitLinkLocalReady(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	requireEvent bool,
) error {
	if log == nil {
		log = slog.Default()
	}

	if !requireEvent && hasUsableLinkLocalAddr(iface) {
		return nil
	}

	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cfg := MonitorConfig{Iface: iface, ConnectionID: "", Connection: nil}
	monitor := NewMonitor(watchCtx, log, cfg)
	if !requireEvent && hasUsableLinkLocalAddr(iface) {
		return nil
	}

	return waitLinkLocalFromEvents(ctx, log, iface, monitor.Events)
}

// WaitLinkLocalReady blocks until iface has a non-tentative, non-DAD-failed
// IPv6 link-local unicast address, or until ctx is canceled.
//
// Readiness is driven by Monitor netlink address events rather than sleeps.
//
// Example:
//
//	Input:  interface enwan0 brought up while fe80::1 is still tentative
//	Output: nil once Linux clears IFA_F_TENTATIVE and emits RTM_NEWADDR
func WaitLinkLocalReady(ctx context.Context, log *slog.Logger, iface string) error {
	return waitLinkLocalReady(ctx, log, iface, false)
}

// OpenWithLinkLocalRetry invokes open for iface and retries after link-local
// readiness fires whenever open fails because the interface lacks a usable
// IPv6 link-local address.
//
// When waitReady is nil, OpenWithLinkLocalRetry uses Monitor-backed link-local
// readiness. Non-readiness errors such as EPERM return immediately without
// waiting.
//
// Example:
//
//	Input:  open returns EADDRNOTAVAIL before DAD completes, then succeeds
//	Output: opened client returned immediately after link-local readiness fires
func OpenWithLinkLocalRetry[T io.Closer](
	ctx context.Context,
	log *slog.Logger,
	iface string,
	open func(string, *slog.Logger) (T, error),
	waitReady func(context.Context, *slog.Logger, string) error,
) (T, error) {
	var zero T

	if log == nil {
		log = slog.Default()
	}

	attempt := 0

	for {
		client, err := open(iface, log)
		if err == nil {
			return client, nil
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			log.WarnContext(ctx, "ra: open canceled", "iface", iface, "err", ctxErr)

			return zero, fmt.Errorf("open RA listener on %s: %w", iface, ctxErr)
		}

		if !isLinkLocalUnavailableError(err) {
			return zero, err
		}

		log.DebugContext(ctx, "ra: waiting for link-local", "iface", iface, "err", err)

		var waitErr error
		if waitReady != nil {
			waitErr = waitReady(ctx, log, iface)
		} else {
			waitErr = waitLinkLocalReady(ctx, log, iface, attempt > 0)
		}

		if waitErr != nil {
			return zero, waitErr
		}

		attempt++
	}
}

// OpenRAClientWhenReady opens an RAClient on iface, retrying cleanly on
// Monitor link-local address events when bind fails before IPv6 DAD finishes.
//
// Example:
//
//	Input:  enwan0 starting up before fe80::/64 finishes DAD
//	Output: connected RAClient once the link-local address becomes usable
func OpenRAClientWhenReady(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (*RAClient, error) {
	return OpenWithLinkLocalRetry(ctx, log, iface, NewRAClient, nil)
}
