//go:build linux

package netlink

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	vnetlink "github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/kernel/addresses"
	"goodkind.io/mwan/core/netstate"
)

const addrUpdateBufSize = 128

// AddressLinkBackend implements core/kernel/addresses.LinkBackend using
// Linux netlink and netif helpers.
type AddressLinkBackend struct{}

// AddressBackendDeps groups injected non-netlink collaborators so
// backends/netlink does not import backends/fs or backends/dhcp.
type AddressBackendDeps struct {
	JournalIO      JournalIO
	OpenLeaseStore func(leaseDir string) (addresses.LeaseStore, error)
	StartDHCPv4    func(ctx context.Context, log *slog.Logger, cfg netstate.DHCPConfig) addresses.DHCPv4Client
	StartDHCPv6    func(ctx context.Context, log *slog.Logger, cfg netstate.DHCPv6PDConfig) (
		addresses.DHCPv6Client,
		error,
	)
}

// NewAddressBackend returns a Linux netlink-backed AddressBackend.
//
// Callstack: start > runtime > [netlink] > addresses
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Wires static reconciler, injected lease recovery store and
//     DHCPv4/DHCPv6 clients, and Linux link/address queries into
//     addresses.Backend.
//
// Example:
//
//	addresses.New(cfg, netlink.NewAddressBackend(deps)) -> live addresses module
func NewAddressBackend(deps AddressBackendDeps) addresses.Backend {
	return addresses.Backend{
		LinkBackend: AddressLinkBackend{},
		OpenStaticReconciler: func(stateFile string) (addresses.StaticReconciler, error) {
			rec, err := NewOwnedStaticReconciler(stateFile, deps.JournalIO)
			if err != nil {
				slog.Warn("netlink: open static reconciler failed", "path", stateFile, "err", err)

				return nil, fmt.Errorf("open static reconciler %s: %w", stateFile, err)
			}

			return &staticReconcilerAdapter{OwnedStaticReconciler: rec}, nil
		},
		OpenLeaseStore: deps.OpenLeaseStore,
		StartDHCPv4:    deps.StartDHCPv4,
		StartDHCPv6:    deps.StartDHCPv6,
	}
}

// LinkByIndex reads Linux link attributes for index.
//
// Callstack: addresses > [netlink] > rtnetlink
//
// Called by:
//
//	core/kernel/addresses DHCP identity and NPT link checks.
//
// What it does:
//  1. Queries vishvananda/netlink for index and returns LinkInfo.
//
// Example:
//
//	Input:  7
//	Output: LinkInfo{Index: 7, Name: "enwan0", Type: "device"}
func (AddressLinkBackend) LinkByIndex(index int) (addresses.LinkInfo, error) {
	link, err := vnetlink.LinkByIndex(index)
	if err != nil {
		slog.Warn("netlink: link by index failed", "index", index, "err", err)

		return addresses.LinkInfo{}, fmt.Errorf("link by index %d: %w", index, err)
	}

	return linkInfoFromNetlink(link), nil
}

// LinkByName reads Linux link attributes for name.
//
// Callstack: addresses > [netlink] > rtnetlink
//
// Called by:
//
//	core/kernel/addresses link verification.
//
// What it does:
//  1. Queries vishvananda/netlink for name and returns normalized LinkInfo.
//
// Example:
//
//	Input:  "enwan0"
//	Output: LinkInfo{Index: 7, Name: "enwan0", Type: "device"}
func (AddressLinkBackend) LinkByName(name string) (addresses.LinkInfo, error) {
	link, err := vnetlink.LinkByName(name)
	if err != nil {
		slog.Warn("netlink: link by name failed", "name", name, "err", err)

		return addresses.LinkInfo{}, fmt.Errorf("link by name %s: %w", name, err)
	}

	return linkInfoFromNetlink(link), nil
}

// ListAddrs lists IP addresses configured on iface.
//
// Callstack: addresses > [netlink] > netif
//
// Called by:
//
//	core/kernel/addresses installed-address verification.
//
// What it does:
//  1. Lists IPv4 and IPv6 addresses configured on iface.
//
// Example:
//
//	Input:  "enwan0"
//	Output: []CurrentAddr{{CIDR: "198.51.100.10/24", Family: "inet"}}
func (AddressLinkBackend) ListAddrs(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) ([]netstate.CurrentAddr, error) {
	return ListAddrs(ctx, log, iface)
}

// SubscribeAddrUpdates subscribes to kernel IP address change notifications.
//
// Callstack: addresses > dhcpv6 > [netlink] > rtnetlink
//
// Called by:
//
//	core/kernel/addresses DHCPv6 DAD failure observer.
//
// What it does:
//  1. Subscribes to vishvananda/netlink address updates and forwards them
//     as core/netstate.AddrUpdate values until canceled.
//
// Example:
//
//	DAD failure on ifindex 7 -> AddrUpdate{LinkIndex: 7, Flags: 0x08}
func (AddressLinkBackend) SubscribeAddrUpdates(
	ctx context.Context,
) (<-chan netstate.AddrUpdate, <-chan error, func(), error) {
	rawUpdates := make(chan vnetlink.AddrUpdate, addrUpdateBufSize)
	errCh := make(chan error, 1)
	done := make(chan struct{})

	err := vnetlink.AddrSubscribeWithOptions(
		rawUpdates,
		done,
		vnetlink.AddrSubscribeOptions{
			ErrorCallback: func(subErr error) {
				select {
				case errCh <- subErr:
				default:
				}
			},
		},
	)
	if err != nil {
		close(done)
		slog.WarnContext(ctx, "netlink: subscribe address updates failed", "err", err)

		return nil, nil, nil, fmt.Errorf("subscribe address updates: %w", err)
	}

	out := make(chan netstate.AddrUpdate, addrUpdateBufSize)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(
					ctx,
					"netlink: address update forwarder panicked",
					"err",
					recovered,
				)
			}

			close(out)
		}()

		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case upd, ok := <-rawUpdates:
				if !ok {
					return
				}

				prefix, _ := netip.ParsePrefix(upd.LinkAddress.String())
				converted := netstate.AddrUpdate{
					LinkIndex: upd.LinkIndex,
					NewAddr:   upd.NewAddr,
					Addr:      prefix.Addr(),
					Prefix:    prefix,
					Flags:     upd.Flags,
				}
				select {
				case out <- converted:
				case <-ctx.Done():
					return
				case <-done:
					return
				}
			}
		}
	}()

	closeOnce := make(chan struct{}, 1)
	closeFn := func() {
		select {
		case closeOnce <- struct{}{}:
			close(done)
		default:
		}
	}

	return out, errCh, closeFn, nil
}

// ObserveLegacyLink resolves an unmanaged link for NPT edge installation.
//
// Callstack: addresses > npt > [netlink]
//
// Called by:
//
//	core/kernel/addresses NPT edge resolution for legacy links.
//
// What it does:
//  1. Looks up the unmanaged host link matching connection.
//
// Example:
//
//	Input:  Connection{ID: "isp-legacy", Name: "enwan0"}
//	Output: LinkInfo{Index: 7, Name: "enwan0"}
func (AddressLinkBackend) ObserveLegacyLink(
	connection interfaceintent.Connection,
) (addresses.LinkInfo, error) {
	observed, err := ObserveLegacyLink(connection)
	if err != nil {
		slog.Warn("netlink: observe legacy link failed", "connection", connection.ID, "err", err)

		return addresses.LinkInfo{}, fmt.Errorf("observe legacy link %s: %w", connection.ID, err)
	}

	return linkInfoFromNetlink(observed.Link), nil
}

// VerifyNPTLocalAddress verifies that prefix is installed and ready on ifIndex.
//
// Callstack: addresses > npt > [netlink]
//
// Called by:
//
//	core/kernel/addresses legacy NPT address reuse check.
//
// What it does:
//  1. Confirms prefix is present and DAD-ready on ifIndex.
//
// Example:
//
//	Input:  ifIndex=7, prefix=2001:db8:beef::1/128
//	Output: nil error when address is present and ready
func (AddressLinkBackend) VerifyNPTLocalAddress(ifIndex int, prefix netip.Prefix) error {
	link, err := vnetlink.LinkByIndex(ifIndex)
	if err != nil {
		slog.Warn("netlink: read link for NPT local address failed", "ifindex", ifIndex, "err", err)

		return fmt.Errorf("read link %d: %w", ifIndex, err)
	}

	if err := VerifyNPTLocalAddress(link, prefix); err != nil {
		slog.Warn(
			"netlink: verify NPT local address failed",
			"ifindex",
			ifIndex,
			"prefix",
			prefix,
			"err",
			err,
		)

		return fmt.Errorf("verify NPT local address %s on %d: %w", prefix, ifIndex, err)
	}

	return nil
}

func linkInfoFromNetlink(link vnetlink.Link) addresses.LinkInfo {
	attrs := link.Attrs()

	return addresses.LinkInfo{
		Index:        attrs.Index,
		Name:         attrs.Name,
		Type:         link.Type(),
		HardwareAddr: attrs.HardwareAddr.String(),
		Alias:        attrs.Alias,
		ParentIndex:  attrs.ParentIndex,
		Identity:     linkIdentity(attrs),
	}
}

type staticReconcilerAdapter struct {
	*OwnedStaticReconciler
}

func (a *staticReconcilerAdapter) EnsureNPTEdge(
	request netstate.NPTEdgeRequest,
	ifIndex int,
) (netstate.NPTEdgeRecord, error) {
	link, err := vnetlink.LinkByIndex(ifIndex)
	if err != nil {
		slog.Warn("netlink: read link for NPT edge failed", "ifindex", ifIndex, "err", err)

		return netstate.NPTEdgeRecord{}, fmt.Errorf("read link %d: %w", ifIndex, err)
	}

	record, err := a.OwnedStaticReconciler.EnsureNPTEdge(request, link)
	if err != nil {
		slog.Warn("netlink: ensure NPT edge failed", "connection", request.ConnectionID, "err", err)

		return record, fmt.Errorf("ensure NPT edge %s: %w", request.ConnectionID, err)
	}

	return record, nil
}
