package networkd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/godbus/dbus/v5"
)

// ConfiguredAddressState identifies an address networkd has installed.
const ConfiguredAddressState = "configured"

var (
	errInvalidAddress       = errors.New("networkd link has an invalid address")
	errInvalidAddressPrefix = errors.New("networkd link has an invalid address prefix")
	errNoAdminState         = errors.New("networkd link has no administrative state")
)

// Address records networkd's acquisition source for a live address.
type Address struct {
	Prefix         netip.Prefix
	ConfigSource   string
	ConfigState    string
	InterfaceIndex int
}

type describedAddress struct {
	Family       int    `json:"Family"`
	Address      []byte `json:"Address"`
	PrefixLength int    `json:"PrefixLength"`
	ConfigSource string `json:"ConfigSource"`
	ConfigState  string `json:"ConfigState"`
}

type linkDescription struct {
	AdministrativeState string             `json:"AdministrativeState"`
	Addresses           []describedAddress `json:"Addresses"`
	index               int
}

// AdministrativeState queries systemd-networkd over D-Bus for a link's
// administrative state without auto-starting an inactive service.
//
// Ownership and release checks call AdministrativeState to inspect whether
// networkd still manages an interface. It returns an error if the D-Bus call
// fails or if networkd reports no administrative state.
//
// Example:
//
//	Release verification queries wan0 and confirms networkd reports
//	unmanaged or absent rather than configured.
func AdministrativeState(ctx context.Context, name string) (string, error) {
	link, err := describeLink(ctx, name)
	if err != nil {
		return "", err
	}

	return link.AdministrativeState, nil
}

// Addresses observes acquisition sources without activating networkd.
//
// Ownership and reconciliation checks call Addresses to read the current
// address prefixes and config sources reported over D-Bus for name. It logs
// a warning and returns an error when the D-Bus query fails or reports an
// invalid address or prefix.
//
// Example:
//
//	A release check queries enatt0 and verifies whether systemd-networkd
//	still reports an active DHCPv6 address on that link.
func Addresses(ctx context.Context, name string) ([]Address, error) {
	result, failure := observeAddresses(ctx, name)
	if failure != nil {
		slog.WarnContext(
			ctx,
			"networkd address observation failed",
			"interface",
			name,
			"error",
			failure,
		)
	}

	return result, failure
}

func observeAddresses(ctx context.Context, name string) ([]Address, error) {
	link, err := describeLink(ctx, name)
	if err != nil {
		return nil, err
	}

	var result []Address

	for _, address := range link.Addresses {
		addr, valid := netip.AddrFromSlice(address.Address)
		if !valid || (address.Family != 2 && address.Family != 10) ||
			(address.Family == 2 && !addr.Is4()) ||
			(address.Family == 10 && !addr.Is6()) {
			slog.WarnContext(
				ctx,
				"networkd link has invalid address",
				"interface",
				name,
				"err",
				errInvalidAddress,
			)

			return nil, fmt.Errorf("%w: %s", errInvalidAddress, name)
		}

		prefix := netip.PrefixFrom(addr, address.PrefixLength)
		if !prefix.IsValid() {
			slog.WarnContext(
				ctx,
				"networkd link has invalid address prefix",
				"interface",
				name,
				"err",
				errInvalidAddressPrefix,
			)

			return nil, fmt.Errorf("%w: %s", errInvalidAddressPrefix, name)
		}

		result = append(
			result,
			Address{
				Prefix:         prefix,
				ConfigSource:   address.ConfigSource,
				ConfigState:    address.ConfigState,
				InterfaceIndex: link.index,
			},
		)
	}

	return result, nil
}

func describeLink(ctx context.Context, name string) (linkDescription, error) {
	result, failure := describeLinkNoLog(ctx, name)
	if failure != nil {
		slog.WarnContext(
			ctx,
			"networkd link observation failed",
			"interface",
			name,
			"error",
			failure,
		)
	}

	return result, failure
}

func describeLinkNoLog(ctx context.Context, name string) (linkDescription, error) {
	var result linkDescription
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		slog.WarnContext(ctx, "networkd bus connect failed", "interface", name, "err", err)

		return result, fmt.Errorf("connect to networkd bus: %w", err)
	}
	defer bus.Close()
	manager := bus.Object("org.freedesktop.network1", "/org/freedesktop/network1")
	var index int32
	var path dbus.ObjectPath
	if err := manager.CallWithContext(
		ctx,
		"org.freedesktop.network1.Manager.GetLinkByName",
		dbus.FlagNoAutoStart,
		name,
	).Store(
		&index,
		&path,
	); err != nil {
		slog.WarnContext(ctx, "networkd link lookup failed", "interface", name, "err", err)

		return result, fmt.Errorf("find networkd link %s: %w", name, err)
	}

	var data string
	if err := bus.Object("org.freedesktop.network1", path).CallWithContext(
		ctx,
		"org.freedesktop.network1.Link.Describe",
		dbus.FlagNoAutoStart,
	).Store(
		&data,
	); err != nil {
		slog.WarnContext(ctx, "networkd link describe call failed", "interface", name, "err", err)

		return result, fmt.Errorf("describe networkd link %s: %w", name, err)
	}

	if err := json.Unmarshal([]byte(data), &result); err != nil {
		slog.WarnContext(ctx, "networkd link decode failed", "interface", name, "err", err)

		return result, fmt.Errorf("decode networkd link %s: %w", name, err)
	}

	if result.AdministrativeState == "" {
		slog.WarnContext(
			ctx,
			"networkd link missing administrative state",
			"interface",
			name,
			"err",
			errNoAdminState,
		)

		return result, fmt.Errorf("%w: %s", errNoAdminState, name)
	}

	result.index = int(index)

	return result, nil
}
