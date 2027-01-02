//go:build linux

package netlink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"

	vnetlink "github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/kernel/addresses"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/daemon/internal/netif"
)

const addrUpdateBufSize = 128

// AddressLinkBackend implements core/kernel/addresses.LinkBackend using
// Linux netlink and netif helpers.
type AddressLinkBackend struct{}

// NewAddressBackend returns a Linux netlink-backed AddressBackend.
//
// Callstack: start > runtime > [netlink] > addresses
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Wires static reconciler, lease recovery store, DHCPv4/DHCPv6
//     clients, and Linux link/address queries into addresses.Backend.
//
// Example:
//
//	addresses.New(cfg, netlink.NewAddressBackend()) -> live addresses module
func NewAddressBackend() addresses.Backend {
	return addresses.Backend{
		LinkBackend: AddressLinkBackend{},
		OpenStaticReconciler: func(stateFile string) (addresses.StaticReconciler, error) {
			rec, err := netif.NewOwnedStaticReconciler(stateFile)
			if err != nil {
				slog.Warn("netlink: open static reconciler failed", "path", stateFile, "err", err)

				return nil, fmt.Errorf("open static reconciler %s: %w", stateFile, err)
			}

			return &staticReconcilerAdapter{OwnedStaticReconciler: rec}, nil
		},
		OpenLeaseStore: func(leaseDir string) (addresses.LeaseStore, error) {
			store, err := netif.NewLeaseRecoveryStore(leaseDir)
			if err != nil {
				slog.Warn("netlink: open lease store failed", "dir", leaseDir, "err", err)

				return nil, fmt.Errorf("open lease store %s: %w", leaseDir, err)
			}

			return &leaseStoreAdapter{inner: store}, nil
		},
		StartDHCPv4: func(
			ctx context.Context,
			log *slog.Logger,
			cfg netstate.DHCPConfig,
		) addresses.DHCPv4Client {
			return &dhcpv4ClientAdapter{inner: netif.StartDHCPClient(ctx, log, cfg)}
		},
		StartDHCPv6: func(
			ctx context.Context,
			log *slog.Logger,
			cfg netstate.DHCPv6PDConfig,
		) (addresses.DHCPv6Client, error) {
			client, err := netif.StartDHCPv6PDClient(ctx, log, cfg)
			if err != nil {
				log.WarnContext(
					ctx,
					"netlink: start DHCPv6 client failed",
					"iface",
					cfg.Iface,
					"err",
					err,
				)

				return nil, fmt.Errorf("start DHCPv6 client on %s: %w", cfg.Iface, err)
			}

			return &dhcpv6ClientAdapter{inner: client}, nil
		},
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
	observed, err := netif.ObserveLegacyLink(connection)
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

	if err := netif.VerifyNPTLocalAddress(link, prefix); err != nil {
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
	*netif.OwnedStaticReconciler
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

type leaseStoreAdapter struct {
	inner *netif.LeaseRecoveryStore
}

func (a *leaseStoreAdapter) PruneUnconfigured(active map[string]bool) error {
	if err := a.inner.PruneUnconfigured(active); err != nil {
		slog.Warn("netlink: prune unconfigured leases failed", "err", err)

		return fmt.Errorf("prune unconfigured leases: %w", err)
	}

	return nil
}

func (a *leaseStoreAdapter) LoadDHCPv4(
	connectionID string,
	ifIndex int,
	actualName string,
	clientID []byte,
) (*netstate.LeaseInfo, error) {
	link, err := net.InterfaceByIndex(ifIndex)
	if err != nil || link.Name != actualName {
		return nil, os.ErrNotExist
	}

	lease, err := a.inner.LoadDHCPv4(connectionID, link, clientID)
	if err != nil {
		slog.Warn("netlink: load DHCPv4 lease failed", "connection", connectionID, "err", err)

		return nil, fmt.Errorf("load DHCPv4 lease %s: %w", connectionID, err)
	}

	return lease, nil
}

func (a *leaseStoreAdapter) SaveDHCPv4(
	connectionID string,
	ifaceName string,
	clientID []byte,
	lease netstate.LeaseInfo,
) error {
	if err := a.inner.SaveDHCPv4(connectionID, ifaceName, clientID, lease); err != nil {
		slog.Warn("netlink: save DHCPv4 lease failed", "connection", connectionID, "err", err)

		return fmt.Errorf("save DHCPv4 lease %s: %w", connectionID, err)
	}

	return nil
}

func (a *leaseStoreAdapter) LoadDHCPv6(
	connectionID string,
	ifIndex int,
	actualName string,
	config netstate.DHCPv6PDConfig,
) (*netstate.DHCPv6PDLease, error) {
	link, err := net.InterfaceByIndex(ifIndex)
	if err != nil || link.Name != actualName {
		return nil, os.ErrNotExist
	}

	lease, err := a.inner.LoadDHCPv6(connectionID, link, config)
	if err != nil {
		slog.Warn("netlink: load DHCPv6 lease failed", "connection", connectionID, "err", err)

		return nil, fmt.Errorf("load DHCPv6 lease %s: %w", connectionID, err)
	}

	return lease, nil
}

func (a *leaseStoreAdapter) SaveDHCPv6(
	connectionID string,
	lease netstate.DHCPv6PDLease,
) error {
	if err := a.inner.SaveDHCPv6(connectionID, lease); err != nil {
		slog.Warn("netlink: save DHCPv6 lease failed", "connection", connectionID, "err", err)

		return fmt.Errorf("save DHCPv6 lease %s: %w", connectionID, err)
	}

	return nil
}

func (a *leaseStoreAdapter) Delete(
	connectionID string,
	protocol netstate.LeaseProtocol,
) error {
	if err := a.inner.Delete(connectionID, protocol); err != nil {
		slog.Warn(
			"netlink: delete lease failed",
			"connection",
			connectionID,
			"protocol",
			protocol,
			"err",
			err,
		)

		return fmt.Errorf("delete lease %s (%s): %w", connectionID, protocol, err)
	}

	return nil
}

type dhcpv4ClientAdapter struct {
	inner *netif.DHCPClient
}

func (a *dhcpv4ClientAdapter) Events() <-chan netstate.LeaseInfo { return a.inner.Events }
func (a *dhcpv4ClientAdapter) LastLease() netstate.LeaseInfo     { return a.inner.LastLease() }
func (a *dhcpv4ClientAdapter) VerifyLease()                      { a.inner.VerifyLease() }

type dhcpv6ClientAdapter struct {
	inner *netif.DHCPv6PDClient
}

func (a *dhcpv6ClientAdapter) Events() <-chan struct{}           { return a.inner.Events }
func (a *dhcpv6ClientAdapter) LastLease() netstate.DHCPv6PDLease { return a.inner.LastLease() }
func (a *dhcpv6ClientAdapter) RecoveryDone() <-chan struct{}     { return a.inner.RecoveryDone() }
func (a *dhcpv6ClientAdapter) Wake()                             { a.inner.Wake() }
func (a *dhcpv6ClientAdapter) DeclineAddress(address netip.Addr) bool {
	return a.inner.DeclineAddress(address)
}
