package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	loopbackLink     = "lo"
	birdBinary       = "bird"
	birdConfigMode   = 0o600
	birdStopTimeout  = 5 * time.Second
	linkUpTimeout    = 30 * time.Second
	routeWaitTimeout = time.Minute
	setupPollPeriod  = 250 * time.Millisecond
)

var (
	errNamespaceExists = errors.New("namespace already exists")
	errLinkInUse       = errors.New("test port is in use")
	errBIRDMissing     = errors.New("install the bird2 package on this host")
)

// SetupNetwork creates the test namespaces and
// configures the test ports inside them.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// Calls:
//   - movePort (setup_linux.go)
//   - waitLinkUp (setup_linux.go)
//   - addRoutes (setup_linux.go)
//
// What it does:
//  1. Refuses a port that is in a bridge or has a
//     global address, because this host may use it.
//  2. Creates each namespace, moves its port, and
//     adds the addresses.
//  3. Waits for each link, then adds the routes.
//  4. Returns an Undo that moves the ports back and
//     deletes the namespaces.
//
// Example:
//
//	On xr11, nic0 moves into namespace probe and
//	gets 10.0.0.2/24.
func (h *LinuxHost) SetupNetwork(
	ctx context.Context,
	ports []runner.HostPort,
) (runner.Undo, error) {
	var steps []func() error

	undo := func(context.Context) error {
		var joined error

		for _, step := range slices.Backward(steps) {
			joined = errors.Join(joined, step())
		}

		return joined
	}

	for _, port := range ports {
		if err := h.movePort(port, &steps); err != nil {
			return undo, err
		}
	}

	// Bring up all ports first. Each port needs a few seconds to
	// negotiate its speed, and the kernel can reject a route
	// through a port that does not have a link yet.
	for _, port := range ports {
		if err := h.waitLinkUp(ctx, port); err != nil {
			return undo, err
		}

		if err := h.inNS(port.Namespace, func() error { return h.addRoutes(port) }); err != nil {
			return undo, err
		}
	}

	return undo, nil
}

func (h *LinuxHost) movePort(port runner.HostPort, steps *[]func() error) error {
	attrs, err := h.checkLinkFree(port.Link)
	if err != nil {
		return err
	}

	if err := h.createNamespace(port.Namespace); err != nil {
		return err
	}

	*steps = append(*steps, func() error { return h.deleteNamespace(port.Namespace) })

	target, err := netns.GetFromName(port.Namespace)
	if err != nil {
		h.logger.Error("open namespace failed", "ns", port.Namespace, "err", err)

		return fmt.Errorf("open namespace %s: %w", port.Namespace, err)
	}
	defer target.Close()

	if err := netlink.LinkSetNsFd(&netlink.Device{LinkAttrs: *attrs}, int(target)); err != nil {
		h.logger.Error("move link failed", "link", port.Link, "ns", port.Namespace, "err", err)

		return fmt.Errorf("move %s to %s: %w", port.Link, port.Namespace, err)
	}

	*steps = append(*steps, func() error { return h.returnLink(port, attrs) })

	return h.inNS(port.Namespace, func() error { return h.configurePort(port) })
}

func (h *LinuxHost) checkLinkFree(name string) (*netlink.LinkAttrs, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		h.logger.Error("find test port failed", "link", name, "err", err)

		return nil, fmt.Errorf("find link %s: %w", name, err)
	}

	if link.Attrs().MasterIndex != 0 {
		h.logger.Error("test port is in a bridge or bond", "link", name, "err", errLinkInUse)

		return nil, fmt.Errorf("%w: %s is in a bridge or bond", errLinkInUse, name)
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		h.logger.Error("list addresses failed", "link", name, "err", err)

		return nil, fmt.Errorf("list addresses on %s: %w", name, err)
	}

	for _, addr := range addrs {
		if !addr.IP.IsLinkLocalUnicast() {
			h.logger.Error("test port has an address", "link", name, "err", errLinkInUse)

			return nil, fmt.Errorf("%w: %s has address %s", errLinkInUse, name, addr.IPNet)
		}
	}

	return link.Attrs(), nil
}

func (h *LinuxHost) createNamespace(name string) error {
	// NewNamed also switches this thread to the new namespace.
	return h.keepNS(func() error {
		created, err := netns.NewNamed(name)
		if errors.Is(err, fs.ErrExist) {
			h.logger.Error("namespace exists", "ns", name, "err", errNamespaceExists)

			return fmt.Errorf(
				"%w: run `ip netns delete %s` if no test uses it",
				errNamespaceExists,
				name,
			)
		}

		if err != nil {
			h.logger.Error("create namespace failed", "ns", name, "err", err)

			return fmt.Errorf("create namespace %s: %w", name, err)
		}

		_ = created.Close()

		return nil
	})
}

func (h *LinuxHost) deleteNamespace(name string) error {
	if err := netns.DeleteNamed(name); err != nil {
		h.logger.Error("delete namespace failed", "ns", name, "err", err)

		return fmt.Errorf("delete namespace %s: %w", name, err)
	}

	return nil
}

func (h *LinuxHost) configurePort(port runner.HostPort) error {
	loopback, err := netlink.LinkByName(loopbackLink)
	if err != nil {
		h.logger.Error("find loopback failed", "ns", port.Namespace, "err", err)

		return fmt.Errorf("find loopback: %w", err)
	}

	link, err := netlink.LinkByName(port.Link)
	if err != nil {
		h.logger.Error("find moved link failed", "link", port.Link, "err", err)

		return fmt.Errorf("find moved link %s: %w", port.Link, err)
	}

	if port.MAC != "" {
		mac, err := net.ParseMAC(port.MAC)
		if err != nil {
			h.logger.Error("parse MAC failed", "mac", port.MAC, "err", err)

			return fmt.Errorf("parse MAC %s: %w", port.MAC, err)
		}

		if err := netlink.LinkSetHardwareAddr(link, mac); err != nil {
			h.logger.Error("set MAC failed", "link", port.Link, "err", err)

			return fmt.Errorf("set MAC on %s: %w", port.Link, err)
		}
	}

	if err := h.addAddresses(loopback, port.LoopbackAddrs); err != nil {
		return err
	}

	return h.addAddresses(link, port.Addrs)
}

func (h *LinuxHost) addAddresses(link netlink.Link, prefixes []netip.Prefix) error {
	name := link.Attrs().Name
	if err := netlink.LinkSetUp(link); err != nil {
		h.logger.Error("bring link up failed", "link", name, "err", err)

		return fmt.Errorf("bring up %s: %w", name, err)
	}

	for _, prefix := range prefixes {
		addr := &netlink.Addr{IPNet: ipNet(prefix)}
		if prefix.Addr().Is6() {
			// Duplicate address detection delays the first bind.
			addr.Flags = unix.IFA_F_NODAD
		}

		if err := netlink.AddrReplace(link, addr); err != nil {
			h.logger.Error("add address failed", "link", name, "addr", prefix, "err", err)

			return fmt.Errorf("add %s to %s: %w", prefix, name, err)
		}
	}

	return nil
}

func (h *LinuxHost) waitLinkUp(ctx context.Context, port runner.HostPort) error {
	return h.pollInNS(
		ctx,
		port.Namespace,
		linkUpTimeout,
		"link "+port.Link+" to come up",
		func() (bool, error) {
			link, err := netlink.LinkByName(port.Link)
			if err != nil {
				h.logger.Error("read link state failed", "link", port.Link, "err", err)

				return false, fmt.Errorf("read link %s: %w", port.Link, err)
			}

			return link.Attrs().OperState == netlink.OperUp, nil
		},
	)
}

func (h *LinuxHost) addRoutes(port runner.HostPort) error {
	for _, route := range port.Routes {
		if err := netlink.RouteReplace(&netlink.Route{
			Dst: ipNet(route.Dst),
			Gw:  route.Via.AsSlice(),
		}); err != nil {
			h.logger.Error("add route failed", "dst", route.Dst, "via", route.Via, "err", err)

			return fmt.Errorf("add route %s via %s: %w", route.Dst, route.Via, err)
		}
	}

	return nil
}

func (h *LinuxHost) returnLink(port runner.HostPort, original *netlink.LinkAttrs) error {
	root, err := netns.Get()
	if err != nil {
		h.logger.Error("read root namespace failed", "err", err)

		return fmt.Errorf("read root namespace: %w", err)
	}
	defer root.Close()

	if err := h.inNS(
		port.Namespace,
		func() error { return h.releaseLink(port, original, root) },
	); err != nil {
		return err
	}

	if original.Flags&net.FlagUp == 0 {
		return nil
	}

	link, err := netlink.LinkByName(port.Link)
	if err != nil {
		h.logger.Error("find returned link failed", "link", port.Link, "err", err)

		return fmt.Errorf("find returned link %s: %w", port.Link, err)
	}

	if err := netlink.LinkSetUp(link); err != nil {
		h.logger.Error("bring returned link up failed", "link", port.Link, "err", err)

		return fmt.Errorf("bring up %s: %w", port.Link, err)
	}

	return nil
}

func (h *LinuxHost) releaseLink(
	port runner.HostPort,
	original *netlink.LinkAttrs,
	root netns.NsHandle,
) error {
	link, err := netlink.LinkByName(port.Link)
	if err != nil {
		h.logger.Error("find link to return failed", "link", port.Link, "err", err)

		return fmt.Errorf("find link %s: %w", port.Link, err)
	}

	if err := netlink.LinkSetDown(link); err != nil {
		h.logger.Error("bring link down failed", "link", port.Link, "err", err)

		return fmt.Errorf("bring down %s: %w", port.Link, err)
	}

	if port.MAC != "" {
		if err := netlink.LinkSetHardwareAddr(link, original.HardwareAddr); err != nil {
			h.logger.Error("restore MAC failed", "link", port.Link, "err", err)

			return fmt.Errorf("restore MAC on %s: %w", port.Link, err)
		}
	}

	if err := netlink.LinkSetNsFd(link, int(root)); err != nil {
		h.logger.Error("return link failed", "link", port.Link, "err", err)

		return fmt.Errorf("return %s to the root namespace: %w", port.Link, err)
	}

	return nil
}

// StartBIRD runs the BIRD routing daemon inside
// nsName until the returned function stops it.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Writes config to a temporary folder.
//  2. Starts bird in the foreground. The process
//     gets the namespace of the thread that
//     starts it.
//
// Example:
//
//	In namespace probe, BIRD learns 0.0.0.0/0 from
//	mwan-daemon over BGP and adds the route.
func (h *LinuxHost) StartBIRD(
	ctx context.Context,
	nsName string,
	config []byte,
) (runner.Undo, error) {
	binary, err := exec.LookPath(birdBinary)
	if err != nil {
		h.logger.Error("find bird failed", "err", errBIRDMissing)

		return nil, fmt.Errorf("%w: %w", errBIRDMissing, err)
	}

	dir, err := os.MkdirTemp("", "fieldtest-bird-")
	if err != nil {
		h.logger.Error("create bird folder failed", "err", err)

		return nil, fmt.Errorf("create bird folder: %w", err)
	}

	configPath := filepath.Join(dir, "bird.conf")
	if err := os.WriteFile(configPath, config, birdConfigMode); err != nil {
		h.logger.Error("write bird config failed", "path", configPath, "err", err)

		return nil, errors.Join(fmt.Errorf("write bird config: %w", err), os.RemoveAll(dir))
	}

	// Only the Undo stops BIRD. Ctrl-C must not stop it before the
	// runner restores the gateway.
	birdCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))

	var stderr bytes.Buffer
	cmd := exec.CommandContext(
		birdCtx,
		binary,
		"-f",
		"-c",
		configPath,
		"-s",
		filepath.Join(dir, "bird.ctl"),
	)
	cmd.Stderr = &stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = birdStopTimeout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := h.inNS(nsName, cmd.Start); err != nil {
		cancel()
		h.logger.Error("start bird failed", "ns", nsName, "err", err)

		return nil, errors.Join(fmt.Errorf("start bird: %w", err), os.RemoveAll(dir))
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error("bird watcher panicked", "panic", rec, "err", errWorkerPanic)
			}
		}()

		waitErr := cmd.Wait()
		if birdCtx.Err() == nil {
			h.logger.Error("bird stopped early", "stderr", stderr.String(), "err", waitErr)
		}
	}()

	return func(context.Context) error {
		cancel()
		<-done

		if err := os.RemoveAll(dir); err != nil {
			h.logger.Error("delete bird folder failed", "dir", dir, "err", err)

			return fmt.Errorf("delete bird folder: %w", err)
		}

		return nil
	}, nil
}

// WaitRoute waits until prefix is in the routing
// table of nsName.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Reads the routes until prefix appears, for
//     up to 1 minute.
//
// Example:
//
//	Returns nil after BIRD adds 0.0.0.0/0 in probe.
func (h *LinuxHost) WaitRoute(ctx context.Context, nsName string, prefix netip.Prefix) error {
	return h.pollInNS(
		ctx,
		nsName,
		routeWaitTimeout,
		"route "+prefix.String()+" in "+nsName,
		func() (bool, error) { return h.hasRoute(prefix) },
	)
}

func (h *LinuxHost) pollInNS(
	ctx context.Context,
	nsName string,
	timeout time.Duration,
	what string,
	ready func() (bool, error),
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(setupPollPeriod)
	defer ticker.Stop()

	for {
		done := false

		if err := h.inNS(
			nsName,
			func() error {
				var readyErr error
				done, readyErr = ready()

				return readyErr
			},
		); err != nil {
			return err
		}

		if done {
			return nil
		}

		select {
		case <-waitCtx.Done():
			h.logger.Error("wait timed out", "for", what, "err", waitCtx.Err())

			return fmt.Errorf("wait for %s: %w", what, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func ipNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   prefix.Addr().AsSlice(),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}
