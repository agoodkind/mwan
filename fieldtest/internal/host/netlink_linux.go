//go:build linux

package host

// Linux netlink implementations manage network namespaces, link MTUs,
// routes, netlink route subscriptions, and management-interface route
// verification without shelling out.
//
// Example:
//
//	VerifyManagementRoute("192.0.2.10:50051", "ens1f1") resolves 192.0.2.10
//	via netlink.RouteGet and confirms its egress link name is "ens1f1".

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

const (
	defaultRouteString = "default"
	routeEventChanCap  = 64
)

// VerifyManagementRoute checks that the kernel route to
// addrOrHost (host or host:port) uses wantIface in the
// host network namespace.
//
// Callstack: gateway > [host]
//
// Called by:
//
//	gateway.Dial (gateway/client.go)
//	T.VerifyManagementRoute (harness/harness.go)
//
// What it does:
//  1. Extracts and resolves the target host IP.
//  2. Queries netlink.RouteGet for that IP.
//  3. Verifies the chosen egress interface equals
//     wantIface and rejects any other interface.
//
// Example:
//
//	If 192.0.2.10 routes out nic0 while lab.json
//	specifies ens1f1, returns ErrWrongManagementInterface.
func VerifyManagementRoute(addrOrHost string, wantIface string) error {
	targetHost := strings.TrimSpace(addrOrHost)
	if hostPart, _, err := net.SplitHostPort(targetHost); err == nil {
		targetHost = hostPart
	}

	if targetHost == "" {
		slog.Error("empty management target host", "input", addrOrHost, "err", ErrInvalidRoute)

		return fmt.Errorf("%w: empty management target host", ErrInvalidRoute)
	}

	resolved := net.ParseIP(targetHost)
	if resolved == nil {
		resolver := &net.Resolver{
			PreferGo:     false,
			StrictErrors: false,
			Dial:         nil,
		}
		ips, lookupErr := resolver.LookupIPAddr(context.Background(), targetHost)
		if lookupErr != nil || len(ips) == 0 {
			slog.Error("resolve management host failed", "host", targetHost, "err", lookupErr)

			return fmt.Errorf("resolve management host %q: %w", targetHost, lookupErr)
		}

		resolved = ips[0].IP
	}

	routes, err := netlink.RouteGet(resolved)
	if err != nil || len(routes) == 0 {
		slog.Error("netlink route get failed", "ip", resolved.String(), "err", err)

		return fmt.Errorf("route get %s: %w", resolved.String(), err)
	}

	link, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		slog.Error("lookup egress link failed", "index", routes[0].LinkIndex, "err", err)

		return fmt.Errorf("lookup egress link %d: %w", routes[0].LinkIndex, err)
	}

	gotIface := link.Attrs().Name
	if gotIface != wantIface {
		slog.Error(
			"management route uses wrong interface",
			"target",
			addrOrHost,
			"got_interface",
			gotIface,
			"want_interface",
			wantIface,
			"err",
			ErrWrongManagementInterface,
		)

		return fmt.Errorf(
			"%w: route to %s uses %s, want %s",
			ErrWrongManagementInterface,
			addrOrHost,
			gotIface,
			wantIface,
		)
	}

	return nil
}

// SetLinkMTU sets iface's MTU inside namespace nsName
// and returns the previous MTU so callers can undo it.
//
// Callstack: harness > [host]
//
// Called by:
//
//	Runner.applyMTUs (harness/executor.go)
//
// What it does:
//  1. Opens a netlink handle for nsName.
//  2. Reads current MTU and applies mtu if different.
//
// Example:
//
//	Input: nsName="probe", iface="nic0", mtu=1600
//	Output: previousMTU=1500
func SetLinkMTU(nsName string, iface string, mtu int) (int, error) {
	handle, closeHandle, err := openNamespaceHandle(nsName)
	if err != nil {
		return 0, err
	}
	defer closeHandle()

	link, err := handle.LinkByName(iface)
	if err != nil {
		slog.Error("lookup link in namespace failed", "ns", nsName, "iface", iface, "err", err)

		return 0, fmt.Errorf("lookup link %s in %s: %w", iface, nsName, err)
	}

	prev := link.Attrs().MTU
	if prev == mtu {
		return prev, nil
	}

	if err := handle.LinkSetMTU(link, mtu); err != nil {
		slog.Error("set link mtu failed", "ns", nsName, "iface", iface, "mtu", mtu, "err", err)

		return 0, fmt.Errorf("set mtu %d on %s in %s: %w", mtu, iface, nsName, err)
	}

	return prev, nil
}

// AddRoute installs a route for prefix via gateway on
// iface inside namespace nsName.
//
// Callstack: harness > [host]
//
// Called by:
//
//	watchAndToggleTestRoute (harness/executor.go)
//	RemoveRouteFault restore (fault/fault.go)
//
// What it does:
//  1. Parses prefix and gateway and opens nsName.
//  2. Installs the route with netlink.RouteReplace.
//
// Example:
//
//	Input: nsName="probe", prefix="198.51.100.128/32",
//	gateway="10.0.0.1", iface="nic0"
func AddRoute(nsName string, prefix string, gateway string, iface string) error {
	route, handle, closeHandle, err := buildNetlinkRoute(nsName, prefix, gateway, iface)
	if err != nil {
		return err
	}
	defer closeHandle()

	if err := handle.RouteReplace(route); err != nil {
		slog.Error("add route failed", "ns", nsName, "prefix", prefix, "err", err)

		return fmt.Errorf("add route %s in %s: %w", prefix, nsName, err)
	}

	return nil
}

// DelRoute removes the route for prefix via gateway on
// iface inside namespace nsName.
//
// Callstack: harness > [host]
//
// Called by:
//
//	watchAndToggleTestRoute (harness/executor.go)
//	RemoveRouteFault.Apply (fault/fault.go)
//
// What it does:
//  1. Parses prefix and gateway and opens nsName.
//  2. Removes the route with netlink.RouteDel.
//
// Example:
//
//	Input: nsName="probe", prefix="0.0.0.0/0",
//	gateway="10.0.0.1", iface="nic0"
func DelRoute(nsName string, prefix string, gateway string, iface string) error {
	route, handle, closeHandle, err := buildNetlinkRoute(nsName, prefix, gateway, iface)
	if err != nil {
		return err
	}
	defer closeHandle()

	if err := handle.RouteDel(route); err != nil {
		slog.Error("delete route failed", "ns", nsName, "prefix", prefix, "err", err)

		return fmt.Errorf("delete route %s in %s: %w", prefix, nsName, err)
	}

	return nil
}

// WatchRoutes subscribes to live netlink route updates
// inside namespace nsName until ctx is canceled.
//
// Callstack: harness > [host]
//
// Called by:
//
//	watchAndToggleTestRoute (harness/executor.go)
//	T.SingleISP (harness/harness.go)
//
// What it does:
//  1. Opens nsName and subscribes to RTM_NEWROUTE and
//     RTM_DELROUTE events via netlink.
//  2. Records each event into the returned RouteWatcher.
//
// Example:
//
//	Adding and deleting a test route in "probe" emits
//	one Added and one Deleted RouteEvent.
func WatchRoutes(ctx context.Context, nsName string) (*RouteWatcher, error) {
	nsHandle, err := netns.GetFromName(nsName)
	if err != nil {
		slog.Error("open netns for route watch failed", "ns", nsName, "err", err)

		return nil, fmt.Errorf("open namespace %s: %w", nsName, err)
	}

	watchCtx, cancel := context.WithCancel(ctx)
	updates := make(chan netlink.RouteUpdate, routeEventChanCap)
	done := make(chan struct{})

	opts := netlink.RouteSubscribeOptions{
		Namespace: &nsHandle,
		ErrorCallback: func(subErr error) {
			slog.Error("route watcher netlink error", "ns", nsName, "err", subErr)
		},
	}

	if err := netlink.RouteSubscribeWithOptions(updates, done, opts); err != nil {
		cancel()
		_ = nsHandle.Close()
		slog.Error("subscribe routes failed", "ns", nsName, "err", err)

		return nil, fmt.Errorf("subscribe routes in %s: %w", nsName, err)
	}

	watcher := NewRouteWatcher(cancel)

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error(
					"route watcher panicked",
					"ns",
					nsName,
					"err",
					fmt.Errorf("%w: %v", ErrInvalidRoute, recovered),
				)
			}
		}()

		defer func() {
			close(done)
			_ = nsHandle.Close()
			watcher.MarkStopped()
		}()

		for {
			select {
			case <-watchCtx.Done():
				return
			case update, ok := <-updates:
				if !ok {
					return
				}

				dst := defaultRouteString
				if update.Dst != nil {
					dst = update.Dst.String()
				}

				switch update.Type {
				case syscall.RTM_NEWROUTE:
					watcher.Record(RouteEvent{
						Added:   true,
						Deleted: false,
						Dst:     dst,
					})
				case syscall.RTM_DELROUTE:
					watcher.Record(RouteEvent{
						Added:   false,
						Deleted: true,
						Dst:     dst,
					})
				}
			}
		}
	}()

	return watcher, nil
}

func runInNamespace(nsName string, action func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		slog.Error("get current netns failed", "err", err)

		return fmt.Errorf("get current namespace: %w", err)
	}

	defer func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
	}()

	targetNS, err := netns.GetFromName(nsName)
	if err != nil {
		slog.Error("open target netns failed", "ns", nsName, "err", err)

		return fmt.Errorf("open namespace %s: %w", nsName, err)
	}

	defer func() { _ = targetNS.Close() }()

	if err := netns.Set(targetNS); err != nil {
		slog.Error("set target netns failed", "ns", nsName, "err", err)

		return fmt.Errorf("enter namespace %s: %w", nsName, err)
	}

	return action()
}

func openNamespaceHandle(nsName string) (*netlink.Handle, func(), error) {
	nsHandle, err := netns.GetFromName(nsName)
	if err != nil {
		slog.Error("open netns failed", "ns", nsName, "err", err)

		return nil, nil, fmt.Errorf("open namespace %s: %w", nsName, err)
	}

	handle, err := netlink.NewHandleAt(nsHandle)
	if err != nil {
		_ = nsHandle.Close()
		slog.Error("open netlink handle failed", "ns", nsName, "err", err)

		return nil, nil, fmt.Errorf("netlink handle in %s: %w", nsName, err)
	}

	cleanup := func() {
		handle.Close()
		_ = nsHandle.Close()
	}

	return handle, cleanup, nil
}

func buildNetlinkRoute(
	nsName string,
	prefix string,
	gateway string,
	iface string,
) (*netlink.Route, *netlink.Handle, func(), error) {
	_, dstNet, err := net.ParseCIDR(prefix)
	if err != nil {
		slog.Error("parse route prefix failed", "prefix", prefix, "err", err)

		return nil, nil, nil, fmt.Errorf("%w: prefix %q: %w", ErrInvalidRoute, prefix, err)
	}

	gwIP := net.ParseIP(gateway)
	if gwIP == nil {
		slog.Error("parse route gateway failed", "gateway", gateway, "err", ErrInvalidRoute)

		return nil, nil, nil, fmt.Errorf("%w: gateway %q", ErrInvalidRoute, gateway)
	}

	handle, closeHandle, err := openNamespaceHandle(nsName)
	if err != nil {
		return nil, nil, nil, err
	}

	link, err := handle.LinkByName(iface)
	if err != nil {
		closeHandle()
		slog.Error("lookup route link failed", "ns", nsName, "iface", iface, "err", err)

		return nil, nil, nil, fmt.Errorf("lookup link %s in %s: %w", iface, nsName, err)
	}

	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       dstNet,
		Gw:        gwIP,
	}

	return route, handle, closeHandle, nil
}
