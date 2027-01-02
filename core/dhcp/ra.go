package dhcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/netstate"
)

const (
	// NDPInitialRSInterval is the RFC 4861 initial
	// Router Solicitation interval.
	NDPInitialRSInterval = 4 * time.Second
	// NDPMaxRSInitialCount is the RFC 4861 count of
	// initial solicitations before backoff starts.
	NDPMaxRSInitialCount = 3
	// NDPMaxRSInterval is the RFC 7559 maximum
	// Router Solicitation backoff interval.
	NDPMaxRSInterval = 3600 * time.Second
	// DHCPv6RAWakeQuiet matches RFC 4861 maximum
	// unsolicited advertisement interval (1800s).
	DHCPv6RAWakeQuiet = 1800 * time.Second
)

// IsUsableLinkLocalAddr reports whether addr is a
// non-tentative, non-DAD-failed IPv6 link-local
// unicast address.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	CIDRHasUsableLinkLocal (ra.go)
//
// What it does:
//  1. Checks IPv6 link-local unicast membership.
//  2. Rejects addresses flagged tentative or
//     DAD-failed.
//
// Example:
//
//	fe80::1 with flags 0 returns true; with
//	IFAFTentative it returns false.
func IsUsableLinkLocalAddr(addr netip.Addr, flags int) bool {
	if !addr.Is6() || !addr.IsLinkLocalUnicast() {
		return false
	}

	return flags&(netstate.IFAFTentative|netstate.IFAFDADFailed) == 0
}

// CIDRHasUsableLinkLocal parses cidr and evaluates
// link-local readiness against flags.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	EventHasUsableLinkLocal (ra.go)
//
// Calls:
//   - IsUsableLinkLocalAddr (ra.go)
//
// What it does:
//  1. Parses cidr as a [netip.Prefix].
//  2. Passes the unmapped address and flags to
//     IsUsableLinkLocalAddr.
//
// Example:
//
//	"fe80::1/64" with flags 0 returns true.
func CIDRHasUsableLinkLocal(cidr string, flags int) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}

	return IsUsableLinkLocalAddr(prefix.Addr().Unmap(), flags)
}

// EventHasUsableLinkLocal checks whether a netstate
// address or resync event contains a usable IPv6
// link-local address.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	WaitLinkLocalFromEvents (ra.go)
//
// Calls:
//   - CIDRHasUsableLinkLocal (ra.go)
//
// What it does:
//  1. Checks EvAddrAdded events directly.
//  2. Scans Snapshot.Addresses on EvResync events.
//
// Example:
//
//	An EvResync snapshot containing a non-tentative
//	fe80::1/64 returns true.
func EventHasUsableLinkLocal(event netstate.Event) bool {
	if event.Kind == netstate.EvAddrAdded {
		return CIDRHasUsableLinkLocal(event.CIDR, event.Flags)
	}

	if event.Kind != netstate.EvResync || event.Snapshot == nil {
		return false
	}

	for _, address := range event.Snapshot.Addresses {
		if CIDRHasUsableLinkLocal(address.CIDR, address.Flags) {
			return true
		}
	}

	return false
}

// IsLinkLocalUnavailableError classifies errors
// caused by a missing or tentative IPv6 link-local
// address.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	OpenWithLinkLocalRetry (ra.go)
//
// What it does:
//  1. Matches EADDRNOTAVAIL and ENODEV errors.
//  2. Checks lowercased error text for link-local
//     or missing interface phrases.
//
// Example:
//
//	syscall.EADDRNOTAVAIL returns true while
//	syscall.EPERM returns false.
func IsLinkLocalUnavailableError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENODEV) {
		return true
	}

	message := strings.ToLower(err.Error())

	return strings.Contains(message, "link-local") ||
		strings.Contains(message, "no ipv6") ||
		strings.Contains(message, "no such network interface")
}

// WaitLinkLocalFromEvents blocks until events
// reports a usable IPv6 link-local address or ctx
// ends.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	RA readiness waiters backed by monitor events.
//
// Calls:
//   - EventHasUsableLinkLocal (ra.go)
//
// What it does:
//  1. Reads netstate events until one carries a
//     usable link-local address.
//  2. Returns a wrapped context error if ctx cancels
//     or events closes first.
//
// Example:
//
//	Tentative fe80::1/64 events are ignored until
//	DAD clears and flags become 0.
func WaitLinkLocalFromEvents(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	events <-chan netstate.Event,
) error {
	if log == nil {
		log = slog.Default()
	}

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

			if EventHasUsableLinkLocal(event) {
				return nil
			}
		}
	}
}

// OpenWithLinkLocalRetry invokes open and retries
// after waitReady succeeds whenever open fails due
// to link-local unavailability.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	Daemon RA socket startup and unit tests.
//
// Calls:
//   - IsLinkLocalUnavailableError (ra.go)
//
// What it does:
//  1. Returns non-readiness errors immediately.
//  2. Calls waitReady and retries open after each
//     link-local unavailability error.
//
// Example:
//
//	EADDRNOTAVAIL waits for DAD completion and then
//	retries open once fe80::/64 is usable.
func OpenWithLinkLocalRetry[T io.Closer](
	ctx context.Context,
	log *slog.Logger,
	iface string,
	open func(string, *slog.Logger) (T, error),
	waitReady func(context.Context, *slog.Logger, string, int) error,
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

		if !IsLinkLocalUnavailableError(err) {
			return zero, err
		}

		log.DebugContext(ctx, "ra: waiting for link-local", "iface", iface, "err", err)
		if err := waitReady(ctx, log, iface, attempt); err != nil {
			return zero, err
		}

		attempt++
	}
}

// WaitDHCPv6RAWithSolicitor sends Router
// Solicitations until an advertisement enables
// DHCPv6 (M flag, or O flag when RequestAddress is
// false) on the matching link index.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	Client6.Run when WaitForRA is true.
//
// Calls:
//   - NextDHCPv6RSInterval (ra.go)
//   - waitDuration (ra.go)
//
// What it does:
//  1. Checks that iface still has linkIndex before
//     and after receiving an advertisement.
//  2. Waits the remaining solicitation interval on
//     non-matching advertisements and backs off per
//     RFC 7559.
//
// Example:
//
//	When an RA sets ManagedConfiguration=true on
//	the same link index, this returns true.
func WaitDHCPv6RAWithSolicitor(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	linkIndex int,
	requestAddress bool,
	socket NDPSocket,
	links LinkOps,
	clk clock.Clock,
) bool {
	if log == nil {
		log = slog.Default()
	}

	if clk == nil {
		clk = clock.NewReal()
	}

	interval := NDPInitialRSInterval
	attempts := 0

	for ctx.Err() == nil {
		link, err := links.LookupLink(iface)
		if err != nil || link.Index != linkIndex {
			return false
		}

		started := clk.Now()
		advertisement, err := socket.ReceiveRA(ctx, interval, true)
		if err == nil &&
			(advertisement.ManagedConfiguration ||
				(!requestAddress && advertisement.OtherConfiguration)) {
			link, err = links.LookupLink(iface)

			return err == nil && link.Index == linkIndex && ctx.Err() == nil
		}

		if err != nil && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			log.WarnContext(ctx, "ra: read failed", "iface", iface, "err", err)

			return false
		}

		if err == nil {
			if remaining := interval - clk.Now().Sub(started); remaining > 0 {
				if !waitDuration(ctx, clk, remaining) {
					return false
				}
			}
		}

		attempts++
		interval = NextDHCPv6RSInterval(attempts, interval)
	}

	return false
}

// NextDHCPv6RSInterval computes the next Router
// Solicitation interval per RFC 4861 and RFC 7559.
//
// Callstack: dhcpv6 > [dhcp] > ra
//
// Called by:
//
//	WaitDHCPv6RAWithSolicitor (ra.go)
//
// Calls:
//   - NextDHCPv6RT (dhcpv6.go)
//
// What it does:
//  1. Keeps NDPInitialRSInterval for the first
//     NDPMaxRSInitialCount attempts.
//  2. Applies jittered doubling capped at
//     NDPMaxRSInterval afterward.
//
// Example:
//
//	Attempt 1 returns 4s; attempt 4 doubles with
//	RFC 8415 jitter up to 3600s.
func NextDHCPv6RSInterval(attempts int, current time.Duration) time.Duration {
	if attempts < NDPMaxRSInitialCount {
		return NDPInitialRSInterval
	}

	return NextDHCPv6RT(current, NDPMaxRSInterval)
}

// ShouldWakeAfterQuiet reports whether an M/O Router
// Advertisement arrived after silence exceeding
// DHCPv6RAWakeQuiet and returns the new timestamp.
//
// Callstack: dhcpv6 > [dhcp] > wake
//
// Called by:
//
//	RA wake watchers on unleased DHCPv6 interfaces.
//
// What it does:
//  1. Returns true when lastConfigured is zero or
//     older than DHCPv6RAWakeQuiet.
//
// Example:
//
//	A first RA with ManagedConfiguration=true wakes
//	Solicit backoff immediately.
func ShouldWakeAfterQuiet(
	now time.Time,
	lastConfigured time.Time,
) bool {
	return lastConfigured.IsZero() || now.Sub(lastConfigured) > DHCPv6RAWakeQuiet
}

func waitDuration(
	ctx context.Context,
	clk clock.Clock,
	duration time.Duration,
) bool {
	if duration <= 0 {
		return ctx.Err() == nil
	}

	timer := clk.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C():
		return true
	}
}
