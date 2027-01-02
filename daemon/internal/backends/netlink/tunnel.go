package netlink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"

	"goodkind.io/mwan/core/netstate"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/core/interfaceintent"
)

const (
	sitLinkType = "sit"
	// The netlink library always sends the path MTU discovery attribute.
	// The kernel clears the outer Don't Fragment bit when the attribute is zero.
	sitPathMTUDiscovery = 1
	// The netlink library always sends the protocol attribute.
	// A zero protocol makes the device also accept IPv4 inside IPv4 packets.
	sitInnerProtocol = unix.IPPROTO_IPV6
)

var (
	errWrongTunnelIdentity        = errors.New("wrong tunnel identity")
	errTunnelEndpointsHeld        = errors.New("another owned tunnel has the configured endpoints")
	errTunnelUnderlayMTUTooLow    = errors.New("tunnel underlay MTU is below the required minimum")
	errTunnelMTUExceedsUnderlay   = errors.New("tunnel MTU exceeds underlay MTU less outer header")
	errConnectionMissingTunnel    = errors.New("connection has no tunnel intent")
	errUnsupportedTunnelProtocol  = errors.New("connection has unsupported tunnel protocol")
	errWrongTunnelDeviceType      = errors.New("link has wrong tunnel device type")
	errInvalidTunnelIntent        = errors.New("connection has invalid tunnel intent")
	errTunnelUnderlayNotPresent   = errors.New("tunnel underlay is not present")
	errInvalidTunnelUnderlayIndex = errors.New("tunnel underlay has invalid index")
)

func tunnelKernelType(protocol interfaceintent.TunnelProtocol) string {
	if protocol == interfaceintent.TunnelProtocol6in4 {
		return sitLinkType
	}

	if protocol == interfaceintent.TunnelProtocolVXLAN {
		return vxlanLinkType
	}

	return ""
}

func (record virtualRecord) kernelType() string {
	if record.Kind == string(interfaceintent.KindTunnel) {
		return tunnelKernelType(interfaceintent.TunnelProtocol(record.TunnelProtocol))
	}

	return record.Kind
}

func isOwnedVirtualType(linkType string) bool {
	return linkType == linkTypeVLAN || linkType == virtualBridgeKind || linkType == sitLinkType ||
		linkType == vxlanLinkType
}

// effectiveTunnelTTL returns the hop limit for every create and update
// request because the kernel applies its own default for zero hop limits.
func effectiveTunnelTTL(tunnel *interfaceintent.Tunnel) uint8 {
	if tunnel.TTL == nil {
		return interfaceintent.DefaultTunnelTTL
	}

	return *tunnel.TTL
}

func tunnelMTU(connection interfaceintent.Connection, underlay netlink.Link) (int, error) {
	overhead := interfaceintent.Tunnel6in4Overhead
	if connection.Link.Tunnel.Protocol == interfaceintent.TunnelProtocolVXLAN {
		overhead = interfaceintent.TunnelVXLANOverhead
	}

	limit := underlay.Attrs().MTU - overhead
	if limit < interfaceintent.IPv6MinimumMTU {
		slog.Warn(
			"tunnel underlay MTU below minimum",
			"tunnel",
			connection.Name,
			"underlay",
			underlay.Attrs().Name,
			"mtu",
			underlay.Attrs().MTU,
			"err",
			errTunnelUnderlayMTUTooLow,
		)

		return 0, fmt.Errorf(
			"%w: tunnel %s underlay %s MTU %d (minimum %d)",
			errTunnelUnderlayMTUTooLow,
			connection.Name,
			underlay.Attrs().Name,
			underlay.Attrs().MTU,
			interfaceintent.IPv6MinimumMTU+overhead,
		)
	}

	if connection.Link.MTU == nil {
		return limit, nil
	}

	configured := int(*connection.Link.MTU)
	if configured > limit {
		slog.Warn(
			"tunnel MTU exceeds underlay limit",
			"tunnel",
			connection.Name,
			"configured_mtu",
			configured,
			"underlay",
			underlay.Attrs().Name,
			"underlay_mtu",
			underlay.Attrs().MTU,
			"err",
			errTunnelMTUExceedsUnderlay,
		)

		return 0, fmt.Errorf(
			"%w: tunnel %s MTU %d exceeds underlay %s MTU %d less %d bytes",
			errTunnelMTUExceedsUnderlay,
			connection.Name,
			configured,
			underlay.Attrs().Name,
			underlay.Attrs().MTU,
			overhead,
		)
	}

	return configured, nil
}

func validateTunnelLink(link netlink.Link, connection interfaceintent.Connection) error {
	tunnel := connection.Link.Tunnel
	if tunnel == nil {
		slog.Warn(
			"connection has no tunnel intent",
			"connection",
			connection.ID,
			"err",
			errConnectionMissingTunnel,
		)

		return fmt.Errorf("%w: %s", errConnectionMissingTunnel, connection.ID)
	}

	kernelType := tunnelKernelType(tunnel.Protocol)
	if kernelType == "" {
		slog.Warn(
			"unsupported tunnel protocol",
			"connection",
			connection.ID,
			"protocol",
			tunnel.Protocol,
			"err",
			errUnsupportedTunnelProtocol,
		)

		return fmt.Errorf(
			"%w: %s (%q)",
			errUnsupportedTunnelProtocol,
			connection.ID,
			tunnel.Protocol,
		)
	}

	if link.Type() != kernelType {
		slog.Warn(
			"link has wrong tunnel device type",
			"link",
			link.Attrs().Name,
			"want",
			kernelType,
			"err",
			errWrongTunnelDeviceType,
		)

		return fmt.Errorf(
			"%w: %s is not %s",
			errWrongTunnelDeviceType,
			link.Attrs().Name,
			kernelType,
		)
	}

	return nil
}

func (r *OwnedLinkReconciler) tunnelUnderlay(
	ctx context.Context,
	connection interfaceintent.Connection,
	pass *ownedLinkPass,
	result *netstate.OwnedLinkResult,
) resolvedLink {
	tunnel := connection.Link.Tunnel
	if tunnel == nil || tunnelKernelType(tunnel.Protocol) == "" || !tunnel.Remote.Is4() ||
		tunnel.Local.IsValid() && !tunnel.Local.Is4() {
		result.Status = netstate.OwnedLinkFailed
		result.Err = fmt.Errorf("%w: %s", errInvalidTunnelIntent, connection.ID)

		return resolvedLink{link: nil}
	}

	if tunnel.Protocol == interfaceintent.TunnelProtocolVXLAN {
		if err := validateVXLANIntent(connection); err != nil {
			result.Status, result.Err = netstate.OwnedLinkFailed, err

			return resolvedLink{link: nil}
		}
	}

	result.Dependency = tunnel.Underlay
	underlay, dependency := r.dependency(ctx, result.Dependency, pass)
	if underlay.link != nil {
		return underlay
	}

	result.Operation = "wait-for-underlay"
	result.Err = fmt.Errorf("%w: %s", errTunnelUnderlayNotPresent, result.Dependency)
	if dependency.Err != nil {
		result.Err = fmt.Errorf(
			"%w: %s: %w",
			errTunnelUnderlayNotPresent,
			result.Dependency,
			dependency.Err,
		)
	}

	if dependency.Status == netstate.OwnedLinkFailed {
		result.Status, result.Operation = netstate.OwnedLinkFailed, "resolve-underlay"
	}

	return resolvedLink{link: nil}
}

func (r *OwnedLinkReconciler) requiredLinks(
	ctx context.Context,
	connection interfaceintent.Connection,
	pass *ownedLinkPass,
	result *netstate.OwnedLinkResult,
) (resolvedLink, resolvedLink, bool) {
	if connection.Link.Kind == interfaceintent.KindVLAN {
		parent := r.vlanParent(ctx, connection, pass, result)

		return parent, resolvedLink{link: nil}, parent.link != nil
	}

	if connection.Link.Kind == interfaceintent.KindTunnel {
		underlay := r.tunnelUnderlay(ctx, connection, pass, result)

		return resolvedLink{link: nil}, underlay, underlay.link != nil
	}

	return resolvedLink{link: nil}, resolvedLink{link: nil}, true
}

func requestedVirtualLink(
	connection interfaceintent.Connection,
	name string,
	parent netlink.Link,
	underlay netlink.Link,
) (resolvedLink, error) {
	if connection.Link.Kind == interfaceintent.KindTunnel {
		if connection.Link.Tunnel.Protocol == interfaceintent.TunnelProtocolVXLAN {
			vxlan, err := requestedVXLAN(name, 0, connection.Link.Tunnel, underlay)

			return resolvedLink{link: vxlan}, err
		}

		sit, err := requestedTunnel(name, 0, connection.Link.Tunnel, underlay)

		return resolvedLink{link: sit}, err
	}

	attrs := netlink.LinkAttrs{Name: name}
	if connection.Link.Kind == interfaceintent.KindVLAN {
		attrs.ParentIndex = parent.Attrs().Index

		return resolvedLink{
			link: &netlink.Vlan{
				LinkAttrs:    attrs,
				VlanId:       int(connection.Link.VLAN.ID),
				VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
			},
		}, nil
	}

	return resolvedLink{link: &netlink.Bridge{LinkAttrs: attrs}}, nil
}

func requestedTunnel(
	name string,
	index int,
	tunnel *interfaceintent.Tunnel,
	underlay netlink.Link,
) (*netlink.Sittun, error) {
	underlayIndex := underlay.Attrs().Index
	if underlayIndex <= 0 || uint64(underlayIndex) > math.MaxUint32 {
		slog.Warn(
			"tunnel underlay has invalid index",
			"underlay",
			underlay.Attrs().Name,
			"index",
			underlayIndex,
			"err",
			errInvalidTunnelUnderlayIndex,
		)

		return nil, fmt.Errorf(
			"%w: %s (%d)",
			errInvalidTunnelUnderlayIndex,
			underlay.Attrs().Name,
			underlayIndex,
		)
	}

	// NewLinkAttrs disables the transmit queue length attribute because a zero LinkAttrs value sets that
	// attribute to zero.
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.Index = name, index
	requested := &netlink.Sittun{
		LinkAttrs: attrs,
		Link:      uint32(underlayIndex),
		Ttl:       effectiveTunnelTTL(tunnel),
		PMtuDisc:  sitPathMTUDiscovery,
		Proto:     sitInnerProtocol,
		Remote:    net.IP(tunnel.Remote.AsSlice()),
	}
	if tunnel.Local.IsValid() {
		requested.Local = net.IP(tunnel.Local.AsSlice())
	}

	return requested, nil
}

func (r *OwnedLinkReconciler) convergedVirtualLink(
	connection interfaceintent.Connection,
	parent netlink.Link,
	underlay netlink.Link,
) (resolvedLink, bool, error) {
	if connection.Link.Kind != interfaceintent.KindTunnel {
		result, err := r.virtualLink(connection, parent, underlay)

		return resolvedLink{link: result.link}, result.created, err
	}

	// The MTU check prevents device creation and updates when the MTU exceeds the underlay limit.
	// The MTU check runs before every kernel change.
	mtu, err := tunnelMTU(connection, underlay)
	if err != nil {
		return resolvedLink{link: nil}, false, err
	}

	result, err := r.virtualLink(connection, parent, underlay)
	if err != nil || result.link == nil {
		return resolvedLink{link: result.link}, result.created, err
	}

	converged, replaced, err := r.convergeTunnel(connection, result.link, underlay)
	if err != nil {
		return resolvedLink{link: nil}, false, err
	}

	if converged.link.Attrs().MTU == mtu {
		return converged, result.created || replaced, nil
	}

	if err := netlink.LinkSetMTU(converged.link, mtu); err != nil {
		slog.Warn(
			"owned tunnel MTU update failed",
			"link",
			converged.link.Attrs().Name,
			"mtu",
			mtu,
			"err",
			err,
		)

		return resolvedLink{link: nil}, false, fmt.Errorf(
			"set MTU on tunnel %s: %w",
			converged.link.Attrs().Name,
			err,
		)
	}

	converged.link.Attrs().MTU = mtu

	return converged, result.created || replaced, nil
}

func recordTunnelIdentity(
	record *virtualRecord,
	tunnel *interfaceintent.Tunnel,
	underlay netlink.Link,
) {
	if tunnel == nil || underlay == nil {
		return
	}

	local := netip.IPv4Unspecified()
	if tunnel.Local.IsValid() {
		local = tunnel.Local
	}

	record.TunnelProtocol, record.ParentIndex = string(tunnel.Protocol), underlay.Attrs().Index
	record.TunnelRemote, record.TunnelLocal = tunnel.Remote.String(), local.String()
	if tunnel.Protocol == interfaceintent.TunnelProtocolVXLAN {
		record.VXLAN = new(*tunnel.VXLAN)
		record.TunnelTTL = effectiveTunnelTTL(tunnel)
		record.Parent, record.ParentMAC = parentRecord(underlay)
		record.ParentBoot, record.ParentKind, record.ParentName = record.BootID, underlay.Type(), underlay.Attrs().Name
	}
}

// The reservation fixes tunnel endpoints before the kernel creates the device.
func validateTemporaryTunnel(
	link netlink.Link,
	connection interfaceintent.Connection,
	record virtualRecord,
) error {
	if err := validateTunnelLink(link, connection); err != nil {
		return err
	}

	if connection.Link.Tunnel.Protocol == interfaceintent.TunnelProtocolVXLAN {
		if !matchesVXLANRecord(link, record) {
			slog.Warn(
				"temporary VXLAN identity does not match its reservation",
				"interface",
				link.Attrs().Name,
				"connection_id",
				connection.ID.String(),
			)

			return fmt.Errorf(
				"quarantined temporary link %s: %w",
				link.Attrs().Name,
				errWrongTunnelIdentity,
			)
		}

		return nil
	}

	observed, ok := link.(*netlink.Sittun)
	if !ok || observed.ParentIndex != record.ParentIndex ||
		tunnelEndpoint(observed.Remote).String() != record.TunnelRemote ||
		tunnelEndpoint(observed.Local).String() != record.TunnelLocal {
		slog.Warn(
			"temporary tunnel identity does not match its reservation",
			"interface",
			link.Attrs().Name,
			"connection_id",
			connection.ID.String(),
		)

		return fmt.Errorf(
			"quarantined temporary link %s: %w",
			link.Attrs().Name,
			errWrongTunnelIdentity,
		)
	}

	return nil
}
