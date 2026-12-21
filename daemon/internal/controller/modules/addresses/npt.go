package addresses

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/networkd"
)

var (
	errNoNPTIntent        = errors.New("addresses: connection has no NPT intent")
	errNPTEdgeUnknownConn = errors.New(
		"NPT edge request does not match a configured connection",
	)
	errNPTNoOwnedLinkResult   = errors.New("addresses: NPT connection has no owned link result")
	errNPTLinkNotReady        = errors.New("addresses: NPT connection link is not ready")
	errNPTLinkIdentityChanged = errors.New("addresses: NPT connection link identity changed")
)

type nptResolvedLink struct {
	link netlink.Link
}

// Ensure authorizes configured NPT intent independently of acquisition
// ownership.
//
// It checks context cancellation, verifies NPTv6 intent on the matching
// connection, resolves the link, reuses matching legacy or DHCPv6 addresses,
// and installs the journaled NPT edge record.
//
// Example:
//
//	Input:  npt requests edge 2001:db8:beef:a00::1/128 on enwebpass0
//	Output: edge verified or installed and recorded in the journal
func (module *Module) Ensure(
	ctx context.Context,
	log *slog.Logger,
	request controller.NPTEdgeRequest,
) (controller.NPTEdgeRecord, error) {
	record, err := module.ensureNPTEdge(ctx, log, request)
	if err != nil {
		log.WarnContext(
			ctx,
			"addresses: NPT edge installation failed",
			"connection",
			request.ConnectionID,
			"err",
			err,
		)
	}

	return record, err
}

func (module *Module) ensureNPTEdge(
	ctx context.Context,
	log *slog.Logger,
	request controller.NPTEdgeRequest,
) (controller.NPTEdgeRecord, error) {
	if err := ctx.Err(); err != nil {
		log.WarnContext(ctx, "addresses: NPT edge context cancelled", "err", err)

		return controller.NPTEdgeRecord{}, fmt.Errorf("ensure NPT edge: %w", err)
	}

	connections, providers := module.connectionIntent()
	for _, connection := range connections {
		if connection.ID != request.ConnectionID || connection.Name != request.Interface {
			continue
		}

		provider := providers[connection.ID.String()]
		if provider.IPv6 == nil || provider.IPv6.Mode != config.TranslationNPTv6 {
			return controller.NPTEdgeRecord{}, fmt.Errorf("%w: %s", errNoNPTIntent, connection.ID)
		}

		resolved, err := module.nptLink(log, connection)
		if err != nil {
			return controller.NPTEdgeRecord{}, err
		}

		reused, err := module.reuseLegacyNPTAddress(
			ctx,
			log,
			connection,
			resolved.link,
			request.Prefix,
		)
		if err != nil || reused {
			return controller.NPTEdgeRecord{}, err
		}

		record, err := module.reconciler.EnsureNPTEdge(request, resolved.link)
		if err != nil {
			return record, fmt.Errorf("install authorized NPT edge: %w", err)
		}

		return record, nil
	}

	return controller.NPTEdgeRecord{}, errNPTEdgeUnknownConn
}

func (module *Module) nptLink(
	log *slog.Logger,
	connection interfaceintent.Connection,
) (nptResolvedLink, error) {
	resolved, err := module.resolveNPTLink(connection)
	if err != nil {
		log.Warn("addresses: NPT link inspection failed", "connection", connection.ID, "err", err)
	}

	return resolved, err
}

func (module *Module) resolveNPTLink(
	connection interfaceintent.Connection,
) (nptResolvedLink, error) {
	if connection.Owner != interfaceintent.OwnerMWAN {
		observed, err := netif.ObserveLegacyLink(connection)
		if err != nil {
			slog.Warn(
				"addresses: inspect legacy NPT link failed",
				"connection",
				connection.ID,
				"err",
				err,
			)

			return nptResolvedLink{link: nil}, fmt.Errorf(
				"inspect configured legacy NPT link: %w",
				err,
			)
		}

		return nptResolvedLink{link: observed.Link}, nil
	}

	if module.Env.OwnedLinks == nil {
		return nptResolvedLink{link: nil}, fmt.Errorf(
			"%w: %s",
			errNPTNoOwnedLinkResult,
			connection.ID,
		)
	}

	ready, ok := module.Env.OwnedLinks.Get(connection.ID.String())
	if !ok {
		return nptResolvedLink{link: nil}, fmt.Errorf(
			"NPT connection %s link is not ready: %w",
			connection.ID,
			controller.ErrOwnedLinkPending,
		)
	}

	if ready.Status != netif.OwnedLinkReady || ready.ConnectionID != connection.ID.String() ||
		ready.Name != connection.Name {
		return nptResolvedLink{link: nil}, fmt.Errorf("%w: %s", errNPTLinkNotReady, connection.ID)
	}

	link, err := netlink.LinkByIndex(ready.IfIndex)
	if err != nil {
		return nptResolvedLink{link: nil}, fmt.Errorf("read NPT owned link: %w", err)
	}

	if link.Attrs().Name != ready.ActualName {
		return nptResolvedLink{link: nil}, fmt.Errorf(
			"%w: %s",
			errNPTLinkIdentityChanged,
			connection.ID,
		)
	}

	return nptResolvedLink{link: link}, nil
}

// Recorded reads the NPT producer receipts currently journaled by the
// addresses module during npt.Module reconciliation.
//
// Only separately scoped NPT edge records written by Ensure are returned;
// ordinary static or DHCP addresses are excluded. Recorded skips netlink
// mutations and returns a snapshot slice.
//
// Example:
//
//	Stale receipt on disk: npt.Module reads Recorded to detect it
//	After rule removal:    Release deletes the stale edge address
func (module *Module) Recorded() []controller.NPTEdgeRecord {
	return module.reconciler.RecordedNPTEdges()
}

// RetainDuringRecovery reports whether an existing NPT edge may remain on its
// link while its cached DHCPv6-PD lease stays valid.
//
// Only MWAN-owned delegated NPTv6 connections with a pending recovery session
// and an unexpired cached lease match this check.
//
// Example:
//
//	Input:  receipt for enwebpass0 edge during a DHCPv6 renewal timeout
//	Output: true while the cached lease for enwebpass0 remains valid
func (module *Module) RetainDuringRecovery(record controller.NPTEdgeRecord) bool {
	connections, providers := module.connectionIntent()
	for _, connection := range connections {
		if connection.ID != record.ConnectionID || connection.Name != record.Interface ||
			connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		provider := providers[connection.ID.String()]
		if provider.IPv6 == nil || provider.IPv6.Mode != config.TranslationNPTv6 ||
			provider.IPv6.NPT == nil ||
			provider.IPv6.NPT.ExternalSource != config.PrefixDelegated {
			return false
		}

		module.sessionMu.Lock()
		defer module.sessionMu.Unlock()
		session := module.dhcpv6Sessions[connection.ID.String()]
		if session == nil || !session.recoveryPending || session.cachedLease == nil ||
			module.Env.OwnedLinks == nil {
			return false
		}

		ready, present := module.Env.OwnedLinks.Get(connection.ID.String())
		if !present || ready.Status != netif.OwnedLinkReady ||
			ready.ConnectionID != session.ready.ConnectionID ||
			ready.Name != session.ready.Name ||
			ready.IfIndex != session.ready.IfIndex ||
			ready.ActualName != session.ready.ActualName ||
			ready.IfIndex != record.InterfaceIndex ||
			ready.ActualName != record.Interface ||
			dhcpv6LinkIdentity(connection, ready, true) != session.identity {
			return false
		}

		link, err := netlink.LinkByIndex(record.InterfaceIndex)
		if err != nil || link.Attrs().Name != record.Interface ||
			!netif.LinkMatchesIdentity(link, record.InterfaceIndex, record.LinkIdentity) {
			return false
		}

		return retainsDelegatedMapping(
			provider.IPv6.NPT,
			session.cachedLease.Prefixes,
			module.clock.Now(),
			record.Prefix.Addr(),
		)
	}

	return false
}

func retainsDelegatedMapping(
	policy *config.NPTv6Translation,
	prefixes []netif.DelegatedPrefix,
	now time.Time,
	address netip.Addr,
) bool {
	bits := policy.DelegatedPrefixBits()

	for _, prefix := range prefixes {
		if !now.Before(prefix.ValidUntil) || bits < prefix.Prefix.Bits() {
			continue
		}

		external := netip.PrefixFrom(prefix.Prefix.Addr(), bits).Masked()
		if retainsLocalMapping(policy.AddressMappings, external, address) {
			return true
		}
	}

	return false
}

func retainsLocalMapping(
	mappings []config.IPv6AddressMapping,
	prefix netip.Prefix,
	address netip.Addr,
) bool {
	for _, mapping := range mappings {
		if mapping.Delivery != interfaceintent.DeliveryLocal {
			continue
		}

		resolved, err := mapping.ResolveExternal(prefix)
		if err == nil && resolved == address {
			return true
		}
	}

	return false
}

// Release removes exact scoped receipts after the caller verifies translation
// removal.
//
// It stops early when ctx is canceled and joins per-record errors so later
// receipts still attempt release when cancellation did not happen.
//
// Example:
//
//	Input:  npt confirms BPF and nftables dropped an old edge on enwebpass0
//	Output: reconciler deletes the journaled edge address and receipt
func (module *Module) Release(
	ctx context.Context,
	log *slog.Logger,
	records []controller.NPTEdgeRecord,
) error {
	var failures error

	for _, record := range records {
		if err := ctx.Err(); err != nil {
			failures = errors.Join(failures, fmt.Errorf("release NPT edge: %w", err))

			break
		}

		if err := module.reconciler.ReleaseNPTEdge(record); err != nil {
			failures = errors.Join(
				failures,
				fmt.Errorf("release NPT edge %s: %w", record.Prefix, err),
			)
		}
	}

	if failures != nil {
		log.WarnContext(ctx, "addresses: NPT edge release failed", "err", failures)
	}

	return failures
}

func (module *Module) reuseLegacyNPTAddress(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
	link netlink.Link,
	prefix netip.Prefix,
) (bool, error) {
	if connection.Owner == interfaceintent.OwnerMWAN || connection.IPv6 == nil {
		return false, nil
	}

	for _, address := range connection.IPv6.Addresses {
		if address.Prefix.Addr() == prefix.Addr() {
			return true, verifyAcquiredNPTAddress(ctx, log, link, address.Prefix)
		}
	}

	if connection.Owner != interfaceintent.OwnerNetworkd ||
		connection.IPv6.DHCP == nil || !*connection.IPv6.DHCP {
		return false, nil
	}

	return module.reuseNetworkdDHCPv6Address(ctx, log, link, prefix)
}

func (module *Module) reuseNetworkdDHCPv6Address(
	ctx context.Context,
	log *slog.Logger,
	link netlink.Link,
	prefix netip.Prefix,
) (bool, error) {
	current, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		log.WarnContext(ctx, "read WAN addresses before checking DHCPv6 ownership", "err", err)

		return false, fmt.Errorf("read WAN addresses: %w", err)
	}

	if !slices.ContainsFunc(
		current,
		func(address netlink.Addr) bool {
			return address.IP.Equal(net.IP(prefix.Addr().AsSlice()))
		},
	) {
		return false, nil
	}

	if module.networkdTimeout <= 0 {
		return false, errNetworkdTimeoutRequired
	}

	observationContext, cancel := context.WithTimeout(ctx, module.networkdTimeout)
	defer cancel()

	observed, err := networkd.Addresses(observationContext, link.Attrs().Name)
	if err != nil {
		log.WarnContext(ctx, "verify NPT address DHCPv6 ownership", "prefix", prefix, "err", err)

		return false, fmt.Errorf("observe networkd DHCPv6 ownership: %w", err)
	}

	for _, address := range observed {
		if address.InterfaceIndex == link.Attrs().Index && address.Prefix == prefix &&
			address.ConfigSource == "DHCPv6" && address.ConfigState == networkd.ConfiguredAddressState {
			return true, verifyAcquiredNPTAddress(ctx, log, link, prefix)
		}
	}

	return false, nil
}

func verifyAcquiredNPTAddress(
	ctx context.Context,
	log *slog.Logger,
	link netlink.Link,
	prefix netip.Prefix,
) error {
	if err := netif.VerifyNPTLocalAddress(link, prefix); err != nil {
		log.WarnContext(ctx, "verify acquired IPv6 mapping address", "prefix", prefix, "err", err)

		return fmt.Errorf("verify acquired IPv6 mapping address: %w", err)
	}

	return nil
}
