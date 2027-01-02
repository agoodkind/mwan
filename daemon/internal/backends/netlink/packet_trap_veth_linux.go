package netlink

// OVS packet-trap ports attach Linux veth pairs as OVS system interfaces so
// OpenFlow can divert ICMPv6 errors to Linux eBPF handlers and return
// translated packets to the switch. Before OVSDB attaches those system ports,
// setup verifies that each configured trap veth pair exists on Linux, creating
// missing pairs with their configured MTU and bringing both ends up.
//
// Example:
//
//	Config with packet-trap pair trap-isp-e / trap-isp-i and port MTU 1600 ->
//	creates Linux veth trap-isp-e <-> trap-isp-i with MTU 1600 and brings both
//	ends up when neither interface exists yet.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/core/ovsconfig"
)

var errPacketTrapPartialPair = errors.New(
	"packet trap veth pair has only one existing Linux interface",
)

type trapLink struct {
	link netlink.Link
}

type packetTrapVethOps struct {
	linkByName func(string) (netlink.Link, error)
	linkAdd    func(netlink.Link) error
	linkSetMTU func(netlink.Link, int) error
	linkSetUp  func(netlink.Link) error
}

func defaultPacketTrapVethOps() packetTrapVethOps {
	return packetTrapVethOps{
		linkByName: netlink.LinkByName,
		linkAdd:    netlink.LinkAdd,
		linkSetMTU: netlink.LinkSetMTU,
		linkSetUp:  netlink.LinkSetUp,
	}
}

// EnsurePacketTrapVeths creates and brings up the configured packet-trap veth
// pairs.
//
// What it does:
//  1. Ensures each configured packet-trap veth pair
//     exists with the requested names and MTU.
//  2. Sets both ends administratively up.
//
// Example:
//
//	missing pair pt0/pt0-ovs -> created and set up
func EnsurePacketTrapVeths(ctx context.Context, config ovsconfig.Config) error {
	return ensurePacketTrapVethsWithOps(ctx, config, defaultPacketTrapVethOps())
}

func ensurePacketTrapVethsWithOps(
	ctx context.Context,
	config ovsconfig.Config,
	ops packetTrapVethOps,
) error {
	if config.PacketTrap == nil || len(config.PacketTrap.Ports) == 0 {
		return nil
	}

	portMTUs := configuredPortMTUs(config.Ports)
	for _, trapPort := range config.PacketTrap.Ports {
		if err := ensurePacketTrapVethPair(ctx, trapPort, portMTUs, ops); err != nil {
			return err
		}
	}

	return nil
}

func configuredPortMTUs(ports []ovsconfig.Port) map[string]int {
	portMTUs := make(map[string]int, len(ports))
	for _, port := range ports {
		if port.MTU != nil && *port.MTU > 0 {
			portMTUs[port.Name] = *port.MTU
		}
	}

	return portMTUs
}

func ensurePacketTrapVethPair(
	ctx context.Context,
	trapPort ovsconfig.PacketTrapPort,
	portMTUs map[string]int,
	ops packetTrapVethOps,
) error {
	egressLink, egressExists, err := lookupTrapLink(ctx, trapPort.EgressPort, ops.linkByName)
	if err != nil {
		return err
	}

	ingressLink, ingressExists, err := lookupTrapLink(ctx, trapPort.IngressPort, ops.linkByName)
	if err != nil {
		return err
	}

	if egressExists && ingressExists {
		if err := ensureTrapLinkUp(ctx, egressLink.link, ops.linkSetUp); err != nil {
			return err
		}

		return ensureTrapLinkUp(ctx, ingressLink.link, ops.linkSetUp)
	}

	if egressExists != ingressExists {
		slog.ErrorContext(
			ctx,
			"Packet trap veth pair is incomplete",
			"egress",
			trapPort.EgressPort,
			"egress_exists",
			egressExists,
			"ingress",
			trapPort.IngressPort,
			"ingress_exists",
			ingressExists,
			"err",
			errPacketTrapPartialPair,
		)

		return fmt.Errorf(
			"%w: egress %q exists=%t, ingress %q exists=%t",
			errPacketTrapPartialPair,
			trapPort.EgressPort,
			egressExists,
			trapPort.IngressPort,
			ingressExists,
		)
	}

	return createPacketTrapVethPair(ctx, trapPort, portMTUs, ops)
}

func createPacketTrapVethPair(
	ctx context.Context,
	trapPort ovsconfig.PacketTrapPort,
	portMTUs map[string]int,
	ops packetTrapVethOps,
) error {
	attrs := netlink.NewLinkAttrs()
	attrs.Name = trapPort.EgressPort

	veth := &netlink.Veth{
		LinkAttrs: attrs,
		PeerName:  trapPort.IngressPort,
	}
	if err := ops.linkAdd(veth); err != nil {
		slog.ErrorContext(
			ctx,
			"Create packet trap veth pair failed",
			"egress",
			trapPort.EgressPort,
			"ingress",
			trapPort.IngressPort,
			"err",
			err,
		)

		return fmt.Errorf(
			"create packet trap veth pair %q/%q: %w",
			trapPort.EgressPort,
			trapPort.IngressPort,
			err,
		)
	}

	for _, portName := range []string{trapPort.EgressPort, trapPort.IngressPort} {
		if err := configureCreatedTrapEnd(ctx, portName, portMTUs, ops); err != nil {
			return err
		}
	}

	return nil
}

func configureCreatedTrapEnd(
	ctx context.Context,
	portName string,
	portMTUs map[string]int,
	ops packetTrapVethOps,
) error {
	link, err := ops.linkByName(portName)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"Lookup created packet trap interface failed",
			"interface",
			portName,
			"err",
			err,
		)

		return fmt.Errorf("lookup created packet trap interface %q: %w", portName, err)
	}

	if mtu, hasMTU := portMTUs[portName]; hasMTU {
		if err := ops.linkSetMTU(link, mtu); err != nil {
			slog.ErrorContext(
				ctx,
				"Set packet trap interface MTU failed",
				"interface",
				portName,
				"mtu",
				mtu,
				"err",
				err,
			)

			return fmt.Errorf("set packet trap interface %q MTU %d: %w", portName, mtu, err)
		}
	}

	if err := ops.linkSetUp(link); err != nil {
		slog.ErrorContext(
			ctx,
			"Bring packet trap interface up failed",
			"interface",
			portName,
			"err",
			err,
		)

		return fmt.Errorf("bring up packet trap interface %q: %w", portName, err)
	}

	return nil
}

func lookupTrapLink(
	ctx context.Context,
	name string,
	linkByName func(string) (netlink.Link, error),
) (trapLink, bool, error) {
	link, err := linkByName(name)
	if err == nil {
		return trapLink{link: link}, true, nil
	}

	if _, missing := errors.AsType[netlink.LinkNotFoundError](err); missing {
		return trapLink{link: nil}, false, nil
	}

	slog.ErrorContext(ctx, "Lookup packet trap interface failed", "interface", name, "err", err)

	return trapLink{link: nil}, false, fmt.Errorf("lookup packet trap interface %q: %w", name, err)
}

func ensureTrapLinkUp(
	ctx context.Context,
	link netlink.Link,
	linkSetUp func(netlink.Link) error,
) error {
	if link.Attrs().Flags&net.FlagUp != 0 {
		return nil
	}

	if err := linkSetUp(link); err != nil {
		name := link.Attrs().Name
		slog.ErrorContext(
			ctx,
			"Bring existing packet trap interface up failed",
			"interface",
			name,
			"err",
			err,
		)

		return fmt.Errorf("bring up packet trap interface %q: %w", name, err)
	}

	return nil
}
