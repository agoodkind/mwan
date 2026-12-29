//go:build linux

// Package host implements Linux load-host
// operations for fieldtest: route checks,
// ethtool link speed, MTU updates, link
// counters, route watching, and UDP traffic.
//
// Example:
//
//	host.New(logger) returns a Host backed by
//	netlink, netns, ethtool, and UDP sockets.
package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ethtoolGSetCmd     = 0x00000001
	speedUnknownU32    = 0xffffffff
	speedHighShiftBits = 16
	routeUpdateBufSize = 64
	routeEventBufSize  = 16
	lookupTimeout      = 5 * time.Second
)

var (
	errUnknownSpeed        = errors.New("ethtool reported unknown link speed")
	errRouteMissing        = errors.New("watched route absent at startup")
	errForbiddenLink       = errors.New("management route exits a forbidden test link")
	errStatsMissing        = errors.New("link statistics missing")
	errNoResolvedIP        = errors.New("target resolved no IP addresses")
	errNoRouteFound        = errors.New("kernel returned no route for target")
	errWorkerPanic         = errors.New("host background goroutine panicked")
	errRouteWatcherStopped = errors.New("route watcher stopped before cancellation")
)

type birdInstance struct {
	configPath  string
	controlSock string
}

// LinuxHost implements runner.Host on Linux.
type LinuxHost struct {
	logger         *slog.Logger
	birdMu         sync.Mutex
	birdInstances  map[string]birdInstance
	dhcpDelayNanos atomic.Int64
	dhcpv4Mu       sync.Mutex
	dhcpv4Client   netip.Addr
	dhcpv4Acked    netip.Addr
	dhcpv4AckCount uint64
	dhcpv4Notify   chan struct{}
	dhcpv6Mu       sync.Mutex
	dhcpv6Prefix   netip.Prefix
	dhcpv6Replied  netip.Prefix
	dhcpv6Notify   chan struct{}
}

// New constructs a LinuxHost for fieldtest.
//
// Callstack: cli > [host]
//
// Called by:
//
//	newRunCommand (internal/cli/command_tree.go)
//
// What it does:
//  1. Stores logger on a LinuxHost value.
//
// Example:
//
//	host.New(logger) returns a ready runner.Host.
func New(logger *slog.Logger) *LinuxHost {
	return &LinuxHost{
		logger:         logger,
		birdMu:         sync.Mutex{},
		birdInstances:  make(map[string]birdInstance),
		dhcpDelayNanos: atomic.Int64{},
		dhcpv4Mu:       sync.Mutex{},
		dhcpv4Client:   netip.Addr{},
		dhcpv4Acked:    netip.Addr{},
		dhcpv4AckCount: 0,
		dhcpv4Notify:   make(chan struct{}),
		dhcpv6Mu:       sync.Mutex{},
		dhcpv6Prefix:   netip.Prefix{},
		dhcpv6Replied:  netip.Prefix{},
		dhcpv6Notify:   make(chan struct{}),
	}
}

// VerifyMgmtRoute checks that traffic to host
// does not exit any link in forbiddenLinks.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Resolves host to an IP address.
//  2. Queries kernel routing table via netlink
//     and rejects forbidden egress links.
//
// Example:
//
//	VerifyMgmtRoute("192.168.1.2",
//	["nic0", "nic1"]) succeeds when the route
//	exits ens1f1.
func (h *LinuxHost) VerifyMgmtRoute(
	hostName string,
	forbiddenLinks []string,
) error {
	lookupCtx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, hostName)
	if err != nil {
		h.logger.Error("resolve management host failed", "host", hostName, "err", err)

		return fmt.Errorf("resolve host %q: %w", hostName, err)
	}

	if len(addrs) == 0 {
		h.logger.Error("resolve management host empty", "host", hostName, "err", errNoResolvedIP)

		return fmt.Errorf("%w: %s", errNoResolvedIP, hostName)
	}

	routes, err := netlink.RouteGet(addrs[0].IP)
	if err != nil {
		h.logger.Error("route lookup failed", "ip", addrs[0].IP.String(), "err", err)

		return fmt.Errorf("route get %s: %w", addrs[0].IP.String(), err)
	}

	if len(routes) == 0 {
		h.logger.Error("route lookup empty", "ip", addrs[0].IP.String(), "err", errNoRouteFound)

		return fmt.Errorf("%w: %s", errNoRouteFound, addrs[0].IP.String())
	}

	link, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		h.logger.Error("lookup egress link failed", "index", routes[0].LinkIndex, "err", err)

		return fmt.Errorf("link index %d: %w", routes[0].LinkIndex, err)
	}

	egress := link.Attrs().Name
	if slices.Contains(forbiddenLinks, egress) {
		h.logger.Error(
			"management route uses test link",
			"host",
			hostName,
			"link",
			egress,
			"err",
			errForbiddenLink,
		)

		return fmt.Errorf("%w: %s", errForbiddenLink, egress)
	}

	return nil
}

type ethtoolCmd struct {
	cmd           uint32
	supported     uint32
	advertising   uint32
	speed         uint16
	duplex        uint8
	port          uint8
	phyAddress    uint8
	transceiver   uint8
	autoneg       uint8
	mdioSupport   uint8
	maxtxpkt      uint32
	maxrxpkt      uint32
	speedHi       uint16
	ethTpMdix     uint8
	ethTpMdixCtrl uint8
	lpAdvertising uint32
	reserved      [2]uint32
}

type ifreqPtr struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
}

// LinkSpeedMbps reads the negotiated link speed
// in Mbps for linkName inside nsName via
// SIOCETHTOOL.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	verifyLinkSpeeds (internal/runner/engine.go)
//
// What it does:
//  1. Switches to nsName and issues ETHTOOL_GSET
//     over a control socket.
//  2. Rejects unknown speed (0xFFFFFFFF) as an
//     error.
//
// Example:
//
//	A 25 Gbps link returns 25000.
func (h *LinuxHost) LinkSpeedMbps(
	nsName string,
	linkName string,
) (uint32, error) {
	var speed uint32
	err := h.inNS(
		nsName,
		func() error {
			sockFD, sockErr := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
			if sockErr != nil {
				h.logger.Error("open ethtool socket failed", "err", sockErr)

				return fmt.Errorf("open ethtool socket: %w", sockErr)
			}
			defer unix.Close(sockFD)

			var ecmd ethtoolCmd
			ecmd.cmd = ethtoolGSetCmd

			var ifr ifreqPtr
			copy(ifr.name[:], linkName)
			ifr.data = unsafe.Pointer(&ecmd)

			_, _, errno := syscall.Syscall(
				syscall.SYS_IOCTL,
				uintptr(sockFD),
				uintptr(unix.SIOCETHTOOL),
				uintptr(unsafe.Pointer(&ifr)),
			)
			if errno != 0 {
				h.logger.Error("SIOCETHTOOL failed", "link", linkName, "err", errno)

				return fmt.Errorf("SIOCETHTOOL %s: %w", linkName, errno)
			}

			combined := (uint32(ecmd.speedHi) << speedHighShiftBits) | uint32(ecmd.speed)
			if combined == speedUnknownU32 || combined == 0 {
				h.logger.Error(
					"ethtool speed unknown",
					"link",
					linkName,
					"raw",
					combined,
					"err",
					errUnknownSpeed,
				)

				return fmt.Errorf("%w on %s", errUnknownSpeed, linkName)
			}

			speed = combined

			return nil
		},
	)
	if err != nil {
		return 0, err
	}

	return speed, nil
}

// SetMTU changes the MTU of linkName in nsName
// and returns the previous MTU.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	applyLinkMTUs (internal/runner/engine.go)
//
// What it does:
//  1. Reads the current link MTU inside nsName.
//  2. Sets the requested MTU via netlink.
//
// Example:
//
//	Changing nic0 from 1500 to 1600 returns 1500.
func (h *LinuxHost) SetMTU(
	nsName string,
	linkName string,
	mtu int,
) (int, error) {
	var previous int
	err := h.inNS(
		nsName,
		func() error {
			link, lookupErr := netlink.LinkByName(linkName)
			if lookupErr != nil {
				h.logger.Error("lookup link for MTU failed", "link", linkName, "err", lookupErr)

				return fmt.Errorf("lookup link %s: %w", linkName, lookupErr)
			}

			previous = link.Attrs().MTU
			if setErr := netlink.LinkSetMTU(link, mtu); setErr != nil {
				h.logger.Error("set link MTU failed", "link", linkName, "mtu", mtu, "err", setErr)

				return fmt.Errorf("set MTU %d on %s: %w", mtu, linkName, setErr)
			}

			return nil
		},
	)
	if err != nil {
		return 0, err
	}

	return previous, nil
}

// LinkCounters reads TX/RX packet and drop
// counters for linkName inside nsName.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	readLinkCounters (internal/runner/engine.go)
//
// What it does:
//  1. Looks up linkName inside nsName via
//     netlink and extracts kernel statistics.
//
// Example:
//
//	Returns a runner.LinkStats snapshot for nic0.
func (h *LinuxHost) LinkCounters(
	nsName string,
	linkName string,
) (runner.LinkStats, error) {
	var stats runner.LinkStats
	err := h.inNS(
		nsName,
		func() error {
			link, lookupErr := netlink.LinkByName(linkName)
			if lookupErr != nil {
				h.logger.Error(
					"lookup link for counters failed",
					"link",
					linkName,
					"err",
					lookupErr,
				)

				return fmt.Errorf("lookup link %s: %w", linkName, lookupErr)
			}

			raw := link.Attrs().Statistics
			if raw == nil {
				h.logger.Error("link statistics missing", "link", linkName, "err", errStatsMissing)

				return fmt.Errorf("%w on %s", errStatsMissing, linkName)
			}

			stats = runner.LinkStats{
				TxPackets: raw.TxPackets,
				RxPackets: raw.RxPackets,
				TxBytes:   raw.TxBytes,
				RxBytes:   raw.RxBytes,
				TxDrops:   raw.TxDropped,
				RxDrops:   raw.RxDropped,
			}

			return nil
		},
	)
	if err != nil {
		return runner.LinkStats{
			TxPackets: 0,
			RxPackets: 0,
			TxBytes:   0,
			RxBytes:   0,
			TxDrops:   0,
			RxDrops:   0,
		}, err
	}

	return stats, nil
}

// WatchRoute subscribes to netlink route events
// in nsName and emits true if prefix is deleted.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Subscribes with ListExisting enabled and
//     verifies prefix exists at startup.
//  2. Emits true on the returned channel when a
//     matching RTM_DELROUTE event arrives.
//
// Example:
//
//	Withdrawing 0.0.0.0/0 in namespace probe
//	emits true on the returned channel.
func (h *LinuxHost) WatchRoute(
	ctx context.Context,
	nsName string,
	prefix netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	updates := make(chan netlink.RouteUpdate, routeUpdateBufSize)
	done := make(chan struct{})

	if err := h.subscribeRouteInNS(nsName, prefix, updates, done); err != nil {
		close(done)

		return nil, err
	}

	out := make(chan runner.RouteEvent, routeEventBufSize)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error("route watcher panicked", "panic", rec, "err", errWorkerPanic)
				out <- runner.RouteEvent{Removed: false, Err: errWorkerPanic}
			}

			close(out)
			close(done)
		}()

		h.forwardRouteEvents(ctx, prefix, updates, out)
	}()

	return out, nil
}

func (h *LinuxHost) subscribeRouteInNS(
	nsName string,
	prefix netip.Prefix,
	updates chan netlink.RouteUpdate,
	done chan struct{},
) error {
	return h.inNS(
		nsName,
		func() error {
			found, listErr := h.hasRoute(prefix)
			if listErr != nil {
				return listErr
			}

			if !found {
				h.logger.Error(
					"watched route missing",
					"ns",
					nsName,
					"prefix",
					prefix.String(),
					"err",
					errRouteMissing,
				)

				return fmt.Errorf("%w: %s in %s", errRouteMissing, prefix.String(), nsName)
			}

			opts := netlink.RouteSubscribeOptions{
				Namespace:              nil,
				ErrorCallback:          nil,
				ListExisting:           true,
				ReceiveBufferSize:      0,
				ReceiveBufferForceSize: false,
				ReceiveTimeout:         nil,
			}
			if subErr := netlink.RouteSubscribeWithOptions(updates, done, opts); subErr != nil {
				h.logger.Error("subscribe route events failed", "ns", nsName, "err", subErr)

				return fmt.Errorf("subscribe routes in %s: %w", nsName, subErr)
			}

			return nil
		},
	)
}

func containsRoutePrefix(routes []netlink.Route, prefix netip.Prefix) bool {
	for _, route := range routes {
		if routeMatchesPrefix(route, prefix) {
			return true
		}
	}

	return false
}

func (h *LinuxHost) forwardRouteEvents(
	ctx context.Context,
	prefix netip.Prefix,
	updates <-chan netlink.RouteUpdate,
	out chan<- runner.RouteEvent,
) {
	for {
		select {
		case <-ctx.Done():
			return
		case upd, ok := <-updates:
			if !ok {
				if ctx.Err() == nil {
					h.logger.Error(
						"route watcher closed unexpectedly",
						"err",
						errRouteWatcherStopped,
					)
					out <- runner.RouteEvent{Removed: false, Err: errRouteWatcherStopped}
				}

				return
			}

			if upd.Type == unix.RTM_DELROUTE && routeMatchesPrefix(upd.Route, prefix) {
				out <- runner.RouteEvent{Removed: true, Err: nil}
			}
		}
	}
}

func familyForPrefix(prefix netip.Prefix) int {
	if prefix.Addr().Is6() {
		return netlink.FAMILY_V6
	}

	return netlink.FAMILY_V4
}

func routeMatchesPrefix(route netlink.Route, want netip.Prefix) bool {
	if route.Dst == nil {
		return want.Bits() == 0 && (route.Family == familyForPrefix(want))
	}

	addr, ok := netip.AddrFromSlice(route.Dst.IP)
	if !ok {
		return false
	}

	ones, _ := route.Dst.Mask.Size()
	got := netip.PrefixFrom(addr.Unmap(), ones)

	return got == want
}

func (h *LinuxHost) inNS(nsName string, action func() error) error {
	if nsName == "" {
		return action()
	}

	return h.keepNS(func() error {
		targetNS, err := netns.GetFromName(nsName)
		if err != nil {
			h.logger.Error("open target netns failed", "ns", nsName, "err", err)

			return fmt.Errorf("open netns %s: %w", nsName, err)
		}
		defer targetNS.Close()

		if err := netns.Set(targetNS); err != nil {
			h.logger.Error("switch to target netns failed", "ns", nsName, "err", err)

			return fmt.Errorf("enter netns %s: %w", nsName, err)
		}

		return action()
	})
}

// keepNS locks the OS thread, saves the current
// network namespace, runs action, and restores
// the saved namespace before unlocking.
func (h *LinuxHost) keepNS(action func() error) error {
	runtime.LockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		h.logger.Error("read current netns failed", "err", err)

		return fmt.Errorf("get current netns: %w", err)
	}
	defer origNS.Close()

	runErr := action()

	if restoreErr := netns.Set(origNS); restoreErr != nil {
		// Leave the OS thread locked so Go discards it rather than
		// running future goroutines inside the wrong namespace.
		h.logger.Error("restore original netns failed", "err", restoreErr)

		return errors.Join(runErr, fmt.Errorf("restore original netns: %w", restoreErr))
	}

	runtime.UnlockOSThread()

	return runErr
}

// hasRoute checks whether prefix exists in the
// routing table of the current thread namespace.
// Call hasRoute inside inNS.
func (h *LinuxHost) hasRoute(prefix netip.Prefix) (bool, error) {
	routes, err := netlink.RouteList(nil, familyForPrefix(prefix))
	if err != nil {
		h.logger.Error("list routes failed", "prefix", prefix, "err", err)

		return false, fmt.Errorf("list routes for %s: %w", prefix, err)
	}

	return containsRoutePrefix(routes, prefix), nil
}
