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
	birdcBinary      = "birdc"
	birdConfigMode   = 0o600
	birdStopTimeout  = 5 * time.Second
	linkUpTimeout    = 30 * time.Second
	routeWaitTimeout = time.Minute
	setupPollPeriod  = 250 * time.Millisecond
)

var (
	errNamespaceExists = errors.New("network namespace already exists")
	errLinkInUse       = errors.New("test port is in use")
	errBIRDMissing     = errors.New("bird binary not found on this host; install the bird2 package")
	errBIRDCMissing    = errors.New(
		"birdc binary not found on this host; install the bird2 package",
	)
	errBIRDNotRunning = errors.New("bird instance is not running in namespace")
)

// SetupNetwork creates the test network
// namespaces and configures each test port.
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
//   - addNeighbors (setup_linux.go)
//
// What it does:
//  1. Rejects any port attached to a bridge or
//     bond or assigned a global IP address to
//     avoid disrupting active host traffic.
//  2. Creates each namespace, moves its port,
//     and assigns configured MAC and IP values.
//  3. Waits for each link to report operational
//     state up, then installs static routes and
//     static neighbor entries.
//  4. Returns an Undo function that returns each
//     port and deletes the created namespaces.
//
// Example:
//
//	On xr11, SetupNetwork moves nic0 into
//	namespace probe and assigns 10.0.0.2/24.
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

	createdNS := make(map[string]bool)
	linkNS := make(map[string]string)

	for _, port := range ports {
		if err := runner.ValidateHostPort(port); err != nil {
			h.logger.Error("invalid host port", "link", port.Link, "err", err)

			return undo, fmt.Errorf("validate host port %s: %w", port.Link, err)
		}

		if port.Tunnel != nil {
			if err := h.createTunnelPort(port, createdNS, &steps); err != nil {
				return undo, err
			}

			continue
		}

		if port.VLANID > 0 {
			if err := h.createVLANPort(port, createdNS, linkNS, &steps); err != nil {
				return undo, err
			}

			continue
		}

		if err := h.movePort(port, createdNS, linkNS, &steps); err != nil {
			return undo, err
		}
	}

	// Bring up all ports first. Each link needs a few
	// seconds to negotiate carrier, and the kernel can
	// reject routes on a link without carrier.
	for _, port := range ports {
		if err := h.waitLinkUp(ctx, port); err != nil {
			return undo, err
		}

		if err := h.inNS(
			port.Namespace,
			func() error {
				if err := h.addRoutes(port); err != nil {
					return err
				}

				return h.addNeighbors(port)
			},
		); err != nil {
			return undo, err
		}
	}

	return undo, nil
}

func (h *LinuxHost) ensureNamespace(
	name string,
	createdNS map[string]bool,
	steps *[]func() error,
) error {
	if createdNS[name] {
		return nil
	}

	if err := h.createNamespace(name); err != nil {
		return err
	}

	createdNS[name] = true
	*steps = append(*steps, func() error { return h.deleteNamespace(name) })

	return nil
}

func (h *LinuxHost) movePort(
	port runner.HostPort,
	createdNS map[string]bool,
	linkNS map[string]string,
	steps *[]func() error,
) error {
	attrs, err := h.checkLinkFree(port.Link)
	if err != nil {
		return err
	}

	if err := h.ensureNamespace(port.Namespace, createdNS, steps); err != nil {
		return err
	}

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

	linkNS[port.Link] = port.Namespace
	*steps = append(*steps, func() error { return h.returnLink(port, attrs) })

	return h.inNS(port.Namespace, func() error { return h.configurePort(port) })
}

func (h *LinuxHost) createVLANPort(
	port runner.HostPort,
	createdNS map[string]bool,
	linkNS map[string]string,
	steps *[]func() error,
) error {
	if err := h.ensureNamespace(port.Namespace, createdNS, steps); err != nil {
		return err
	}

	parentNS := linkNS[port.ParentLink]
	if err := h.inNS(
		parentNS,
		func() error {
			parent, err := netlink.LinkByName(port.ParentLink)
			if err != nil {
				h.logger.Error("find VLAN parent failed", "parent", port.ParentLink, "err", err)

				return fmt.Errorf("find VLAN parent %s: %w", port.ParentLink, err)
			}

			attrs := netlink.NewLinkAttrs()
			attrs.Name = port.Link
			attrs.ParentIndex = parent.Attrs().Index

			vlan := &netlink.Vlan{
				LinkAttrs:    attrs,
				VlanId:       int(port.VLANID),
				VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
			}
			if err := netlink.LinkAdd(vlan); err != nil {
				h.logger.Error(
					"create VLAN link failed",
					"link",
					port.Link,
					"parent",
					port.ParentLink,
					"vlan",
					port.VLANID,
					"err",
					err,
				)

				return fmt.Errorf("create VLAN %s on %s: %w", port.Link, port.ParentLink, err)
			}

			if port.Namespace == parentNS {
				return nil
			}

			target, err := netns.GetFromName(port.Namespace)
			if err != nil {
				_ = netlink.LinkDel(vlan)
				h.logger.Error("open VLAN namespace failed", "ns", port.Namespace, "err", err)

				return fmt.Errorf("open namespace %s: %w", port.Namespace, err)
			}
			defer target.Close()

			if err := netlink.LinkSetNsFd(vlan, int(target)); err != nil {
				_ = netlink.LinkDel(vlan)
				h.logger.Error(
					"move VLAN link failed",
					"link",
					port.Link,
					"ns",
					port.Namespace,
					"err",
					err,
				)

				return fmt.Errorf("move VLAN %s to %s: %w", port.Link, port.Namespace, err)
			}

			return nil
		},
	); err != nil {
		return err
	}

	*steps = append(*steps, func() error { return h.deleteVLANLink(port.Namespace, port.Link) })

	return h.inNS(port.Namespace, func() error { return h.configurePort(port) })
}

func (h *LinuxHost) createTunnelPort(
	port runner.HostPort,
	createdNS map[string]bool,
	steps *[]func() error,
) error {
	if err := h.ensureNamespace(port.Namespace, createdNS, steps); err != nil {
		return err
	}

	if err := h.inNS(
		port.Namespace,
		func() error {
			attrs := netlink.NewLinkAttrs()
			attrs.Name = port.Link

			vtepIndex := 0
			if port.ParentLink != "" {
				parent, err := netlink.LinkByName(port.ParentLink)
				if err != nil {
					h.logger.Error(
						"find tunnel parent link failed",
						"parent",
						port.ParentLink,
						"err",
						err,
					)

					return fmt.Errorf("find tunnel parent %s: %w", port.ParentLink, err)
				}

				vtepIndex = parent.Attrs().Index
			}

			vxlan := &netlink.Vxlan{
				LinkAttrs:    attrs,
				VxlanId:      int(port.Tunnel.VNI),
				VtepDevIndex: vtepIndex,
				SrcAddr:      port.Tunnel.Local.AsSlice(),
				Group:        port.Tunnel.Remote.AsSlice(),
				Port:         port.Tunnel.Port,
			}
			if err := netlink.LinkAdd(vxlan); err != nil {
				h.logger.Error(
					"create VXLAN link failed",
					"link",
					port.Link,
					"vni",
					port.Tunnel.VNI,
					"err",
					err,
				)

				return fmt.Errorf("create VXLAN %s: %w", port.Link, err)
			}

			return nil
		},
	); err != nil {
		return err
	}

	*steps = append(*steps, func() error { return h.deleteVLANLink(port.Namespace, port.Link) })

	return h.inNS(port.Namespace, func() error { return h.configurePort(port) })
}

func (h *LinuxHost) deleteVLANLink(nsName string, linkName string) error {
	return h.inNS(
		nsName,
		func() error {
			link, err := netlink.LinkByName(linkName)
			if err != nil {
				h.logger.Error("find VLAN link to delete failed", "link", linkName, "err", err)

				return fmt.Errorf("find VLAN link %s: %w", linkName, err)
			}

			if err := netlink.LinkDel(link); err != nil {
				h.logger.Error("delete VLAN link failed", "link", linkName, "err", err)

				return fmt.Errorf("delete VLAN link %s: %w", linkName, err)
			}

			return nil
		},
	)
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
	// NewNamed switches the calling thread into the
	// new namespace. keepNS restores the original.
	return h.keepNS(func() error {
		created, err := netns.NewNamed(name)
		if errors.Is(err, fs.ErrExist) {
			h.logger.Error("namespace exists", "ns", name, "err", errNamespaceExists)

			return fmt.Errorf(
				"%w: confirm another test is not using %s, then run `ip netns delete %s`",
				errNamespaceExists,
				name,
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

			if port.Tunnel != nil {
				return link.Attrs().OperState == netlink.OperUp ||
					(link.Attrs().OperState == netlink.OperUnknown &&
						link.Attrs().Flags&net.FlagUp != 0), nil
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

func (h *LinuxHost) addNeighbors(port runner.HostPort) error {
	if len(port.Neighbors) == 0 {
		return nil
	}

	link, err := netlink.LinkByName(port.Link)
	if err != nil {
		h.logger.Error("find neighbor link failed", "link", port.Link, "err", err)

		return fmt.Errorf("find neighbor link %s: %w", port.Link, err)
	}

	for _, neighbor := range port.Neighbors {
		mac, err := net.ParseMAC(neighbor.MAC)
		if err != nil {
			h.logger.Error(
				"parse neighbor MAC failed",
				"link",
				port.Link,
				"ip",
				neighbor.IP,
				"mac",
				neighbor.MAC,
				"err",
				err,
			)

			return fmt.Errorf("parse neighbor MAC %s on %s: %w", neighbor.MAC, port.Link, err)
		}

		if err := netlink.NeighSet(&netlink.Neigh{
			LinkIndex:    link.Attrs().Index,
			State:        netlink.NUD_PERMANENT,
			IP:           neighbor.IP.AsSlice(),
			HardwareAddr: mac,
		}); err != nil {
			h.logger.Error(
				"add neighbor failed",
				"link",
				port.Link,
				"ip",
				neighbor.IP,
				"mac",
				neighbor.MAC,
				"err",
				err,
			)

			return fmt.Errorf(
				"add neighbor %s (%s) on %s: %w",
				neighbor.IP,
				neighbor.MAC,
				port.Link,
				err,
			)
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
// nsName until the returned Undo stops it.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Writes config to a temporary directory.
//  2. Starts bird in the foreground inside nsName.
//     The child process inherits that namespace.
//  3. Returns an Undo function that stops bird
//     and removes the temporary directory.
//
// Example:
//
//	In namespace probe, BIRD learns 0.0.0.0/0 from
//	mwan-daemon over BGP and installs that route.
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
		h.logger.Error("create bird temp directory failed", "err", err)

		return nil, fmt.Errorf("create bird temp directory: %w", err)
	}

	configPath := filepath.Join(dir, "bird.conf")
	if err := os.WriteFile(configPath, config, birdConfigMode); err != nil {
		h.logger.Error("write bird config failed", "path", configPath, "err", err)

		return nil, errors.Join(fmt.Errorf("write bird config: %w", err), os.RemoveAll(dir))
	}

	// Only the returned Undo stops BIRD. Detaching
	// from ctx prevents Ctrl-C from killing BIRD
	// before cleanup restores the gateway.
	birdCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))

	controlSock := filepath.Join(dir, "bird.ctl")

	var stderr bytes.Buffer
	cmd := exec.CommandContext(birdCtx, binary, "-f", "-c", configPath, "-s", controlSock)
	cmd.Stderr = &stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = birdStopTimeout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := h.inNS(nsName, cmd.Start); err != nil {
		cancel()
		h.logger.Error("start bird failed", "ns", nsName, "err", err)

		return nil, errors.Join(fmt.Errorf("start bird: %w", err), os.RemoveAll(dir))
	}

	h.birdMu.Lock()
	h.birdInstances[nsName] = birdInstance{
		configPath:  configPath,
		controlSock: controlSock,
	}
	h.birdMu.Unlock()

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
			h.logger.Error("bird exited unexpectedly", "stderr", stderr.String(), "err", waitErr)
		}
	}()

	return func(context.Context) error {
		h.birdMu.Lock()
		delete(h.birdInstances, nsName)
		h.birdMu.Unlock()

		cancel()
		<-done

		if err := os.RemoveAll(dir); err != nil {
			h.logger.Error("delete bird temp directory failed", "dir", dir, "err", err)

			return fmt.Errorf("delete bird temp directory: %w", err)
		}

		return nil
	}, nil
}

// ReconfigureBIRD updates the BIRD config file
// for nsName and runs birdc configure against
// its control socket without restarting BIRD.
//
// Callstack: cli > runner > tests > [host]
//
// Called by:
//
//	newBGPPrefixWithdrawalAction (internal/tests/ovs/prefix_withdrawal.go)
//	newBGPCommunityRemovalAction (internal/tests/ovs/remove_community.go)
//
// What it does:
//  1. Looks up the active BIRD config path and
//     control socket for nsName.
//  2. Writes config to the BIRD config path.
//  3. Runs birdc -s <socket> configure so BIRD
//     sends live BGP updates or withdrawals.
//
// Example:
//
//	Calling ReconfigureBIRD in namespace probe
//	without 10.10.2.0/24 withdraws that prefix
//	over the established iBGP session.
func (h *LinuxHost) ReconfigureBIRD(
	ctx context.Context,
	nsName string,
	config []byte,
) error {
	h.birdMu.Lock()
	inst, ok := h.birdInstances[nsName]
	h.birdMu.Unlock()

	if !ok {
		h.logger.Error("bird not running in namespace", "ns", nsName, "err", errBIRDNotRunning)

		return fmt.Errorf("%w: %s", errBIRDNotRunning, nsName)
	}

	binary, err := exec.LookPath(birdcBinary)
	if err != nil {
		h.logger.Error("find birdc failed", "err", errBIRDCMissing)

		return fmt.Errorf("%w: %w", errBIRDCMissing, err)
	}

	if err := os.WriteFile(inst.configPath, config, birdConfigMode); err != nil {
		h.logger.Error("write updated bird config failed", "path", inst.configPath, "err", err)

		return fmt.Errorf("write updated bird config: %w", err)
	}

	var output bytes.Buffer
	cmd := exec.CommandContext(ctx, binary, "-s", inst.controlSock, "configure")
	cmd.Stdout = &output
	cmd.Stderr = &output

	if err := cmd.Run(); err != nil {
		h.logger.Error(
			"birdc configure failed",
			"ns",
			nsName,
			"output",
			output.String(),
			"err",
			err,
		)

		return fmt.Errorf("birdc configure in %s (%s): %w", nsName, output.String(), err)
	}

	return nil
}

// WaitRoute polls the routing table of nsName
// until prefix appears or the wait expires.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// Calls:
//   - pollInNS (setup_linux.go)
//   - hasRoute (linux.go)
//
// What it does:
//  1. Polls the routing table in nsName every
//     250ms for up to 1 minute until prefix is
//     present.
//
// Example:
//
//	Returns nil after BIRD installs 0.0.0.0/0 in
//	namespace probe.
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

// SetLinkMAC changes the hardware MAC address of
// linkName inside nsName, cycling the link down
// and back up if it was administratively up.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	table0RefreshTunnelAction (internal/tests/ovs/table0_refresh.go)
//
// What it does:
//  1. Parses mac with [net.ParseMAC].
//  2. Switches into nsName, saves global IPv6
//     addresses and non-kernel routes on
//     linkName if up, brings linkName down,
//     applies the new MAC, and brings it back
//     up.
//  3. Waits for linkName to report carrier up,
//     restores saved IPv6 addresses and routes,
//     and broadcasts a Gratuitous ARP
//     announcement for each global IPv4 address
//     on linkName.
//
// Example:
//
//	SetLinkMAC(ctx, "isp", "nic1",
//	"00:00:5e:00:53:22") rewrites nic1's MAC so
//	OVS relearns the tunnel peer hardware address.
func (h *LinuxHost) SetLinkMAC(
	ctx context.Context,
	nsName string,
	linkName string,
	mac string,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set link MAC canceled: %w", err)
	}

	parsedMAC, err := net.ParseMAC(mac)
	if err != nil {
		h.logger.Error("parse MAC failed", "mac", mac, "err", err)

		return fmt.Errorf("parse MAC %s: %w", mac, err)
	}

	var snapshot linkMACSnapshot
	if err := h.inNS(
		nsName,
		func() error {
			var applyErr error
			snapshot, applyErr = h.applyLinkMAC(linkName, parsedMAC)

			return applyErr
		},
	); err != nil {
		return err
	}

	if !snapshot.wasUp {
		return nil
	}

	if err := h.waitLinkUp(
		ctx,
		runner.HostPort{
			Namespace:     nsName,
			Link:          linkName,
			ParentLink:    "",
			VLANID:        0,
			Tunnel:        nil,
			MAC:           "",
			Addrs:         nil,
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
	); err != nil {
		return err
	}

	return h.restoreRoutesAndAnnounceMAC(nsName, linkName, parsedMAC, snapshot)
}

// SetLoopbackAddr adds or removes addr on the
// loopback interface (lo) inside nsName.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	table0RefreshVLANAction (internal/tests/ovs/table0_refresh.go)
//
// What it does:
//  1. Switches into nsName and locates lo.
//  2. Calls AddrReplace when present is true, or
//     AddrDel when present is false.
//
// Example:
//
//	SetLoopbackAddr(ctx, "isp-a",
//	198.51.100.2/32, false) removes the ISP health
//	probe target to trigger an ISP health flap.
func (h *LinuxHost) SetLoopbackAddr(
	ctx context.Context,
	nsName string,
	addr netip.Prefix,
	present bool,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set loopback addr canceled: %w", err)
	}

	return h.inNS(
		nsName,
		func() error {
			loopback, err := netlink.LinkByName(loopbackLink)
			if err != nil {
				h.logger.Error("find loopback failed", "ns", nsName, "err", err)

				return fmt.Errorf("find loopback in %s: %w", nsName, err)
			}

			nlAddr := &netlink.Addr{IPNet: ipNet(addr)}
			if addr.Addr().Is6() {
				nlAddr.Flags = unix.IFA_F_NODAD
			}

			if present {
				if err := netlink.AddrReplace(loopback, nlAddr); err != nil {
					h.logger.Error(
						"add loopback addr failed",
						"ns",
						nsName,
						"addr",
						addr,
						"err",
						err,
					)

					return fmt.Errorf("add loopback %s in %s: %w", addr, nsName, err)
				}

				return nil
			}

			if err := netlink.AddrDel(loopback, nlAddr); err != nil {
				h.logger.Error(
					"delete loopback addr failed",
					"ns",
					nsName,
					"addr",
					addr,
					"err",
					err,
				)

				return fmt.Errorf("delete loopback %s in %s: %w", addr, nsName, err)
			}

			return nil
		},
	)
}

func ipNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   prefix.Addr().AsSlice(),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}
