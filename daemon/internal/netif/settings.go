package netif

// Link settings helpers apply hardware addresses, MTU,
// and administrative link state to owned interfaces.
// Linux clears IFF_UP on VLAN children when the parent
// goes administratively down and rejects raising the
// child with ENETDOWN until the parent returns.
//
//	wan-under down -> enwan0 stays OwnedLinkReady
//	wan-under up   -> reconciler raises enwan0

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/interfaceintent"
)

// OwnedLinkPreparer applies per-link settings to a down owned link before the
// link reconciler sets the link up. The kernel reads some settings only at the
// moment the link starts IPv6 address configuration.
type OwnedLinkPreparer func(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
	link OwnedLinkResult,
) error

func applyLinkHardwareAddress(
	link *netlink.Link,
	configured string,
) (bool, error) {
	if configured == "" {
		return false, nil
	}

	current := *link
	address, err := net.ParseMAC(configured)
	if err != nil {
		slog.Warn("configured link MAC is invalid", "link", current.Attrs().Name, "err", err)

		return false, fmt.Errorf("parse configured MAC: %w", err)
	}

	if strings.EqualFold(current.Attrs().HardwareAddr.String(), address.String()) {
		return false, nil
	}

	if err := netlink.LinkSetHardwareAddr(current, address); err != nil {
		slog.Warn("link MAC update failed", "link", current.Attrs().Name, "err", err)

		return false, fmt.Errorf("set MAC on %s: %w", current.Attrs().Name, err)
	}

	updated, err := netlink.LinkByIndex(current.Attrs().Index)
	if err != nil {
		slog.Warn("reload link after MAC update failed", "link", current.Attrs().Name, "err", err)

		return true, fmt.Errorf("reload %s after MAC update: %w", current.Attrs().Name, err)
	}

	*link = updated

	return true, nil
}

func applyLinkSettings(
	ctx context.Context,
	pass *ownedLinkPass,
	link netlink.Link,
	parent netlink.Link,
	connection interfaceintent.Connection,
	result OwnedLinkResult,
) error {
	settings := connection.Link
	if settings.MTU != nil && link.Attrs().MTU != int(*settings.MTU) {
		if err := netlink.LinkSetMTU(link, int(*settings.MTU)); err != nil {
			slog.Warn(
				"link MTU update failed",
				"link",
				link.Attrs().Name,
				"mtu",
				*settings.MTU,
				"err",
				err,
			)

			return fmt.Errorf("set MTU on %s: %w", link.Attrs().Name, err)
		}
	}

	return applyLinkEnabled(ctx, pass, link, parent, connection, result)
}

func applyLinkEnabled(
	ctx context.Context,
	pass *ownedLinkPass,
	link netlink.Link,
	parent netlink.Link,
	connection interfaceintent.Connection,
	result OwnedLinkResult,
) error {
	desired := connection.Enabled == nil || *connection.Enabled
	if desired == (link.Attrs().Flags&net.FlagUp != 0) {
		return nil
	}

	if desired {
		if vlanParentDown(connection, parent) {
			return nil
		}

		prepareLink(ctx, pass, connection, result)
		if err := netlink.LinkSetUp(link); err != nil {
			if vlanParentWentDown(connection, parent, err) {
				return nil
			}

			slog.Warn("link enable failed", "link", link.Attrs().Name, "err", err)

			return fmt.Errorf("raise link %s: %w", link.Attrs().Name, err)
		}

		return nil
	}

	if err := netlink.LinkSetDown(link); err != nil {
		slog.Warn("link disable failed", "link", link.Attrs().Name, "err", err)

		return fmt.Errorf("lower link %s: %w", link.Attrs().Name, err)
	}

	return nil
}

// vlanParentDown reports whether an owned VLAN cannot go
// administratively up yet because its parent is down.
func vlanParentDown(
	connection interfaceintent.Connection,
	parent netlink.Link,
) bool {
	return connection.Link != nil &&
		connection.Link.Kind == interfaceintent.KindVLAN &&
		parent != nil &&
		parent.Attrs().Flags&net.FlagUp == 0
}

// vlanParentWentDown handles the race where a VLAN parent
// drops administratively between link lookup and LinkSetUp.
func vlanParentWentDown(
	connection interfaceintent.Connection,
	parent netlink.Link,
	err error,
) bool {
	if !errors.Is(err, syscall.ENETDOWN) ||
		connection.Link == nil ||
		connection.Link.Kind != interfaceintent.KindVLAN ||
		parent == nil {
		return false
	}

	parentNow, lookupErr := netlink.LinkByIndex(parent.Attrs().Index)

	return lookupErr == nil && parentNow.Attrs().Flags&net.FlagUp == 0
}

// prepareLink runs while the link is still down. The kernel sends Router
// Solicitations only when the link-local address finishes duplicate address
// detection after the link comes up, and only when accept_ra already permits
// advertisements at that moment. A preparation failure leaves the link
// unprepared, and the link still goes up. The later kernel policy pass on the
// ready link reports the same error.
func prepareLink(
	ctx context.Context,
	pass *ownedLinkPass,
	connection interfaceintent.Connection,
	result OwnedLinkResult,
) {
	if pass.prepare == nil || result.ActualName != connection.Name {
		return
	}

	if err := pass.prepare(ctx, pass.log, connection, result); err != nil {
		pass.log.WarnContext(
			ctx,
			"owned link preparation failed",
			"link",
			result.ActualName,
			"connection_id",
			result.ConnectionID,
			"err",
			err,
		)
	}
}
