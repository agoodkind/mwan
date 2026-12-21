package addresses

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/clock"
	"goodkind.io/mwan/daemon/internal/netif"
)

// leaseLifetimeSeconds rounds down to whole seconds, allowing expiry one
// second before ValidUntil. The 2 second cutoff covers that rounding loss and
// adds one second of margin.
const (
	minimumKernelAddressLifetime = 2 * time.Second
	dhcpv6AddrUpdateBufSize      = 128
	ipv6HostPrefixBits           = 128
)

var (
	errDHCPv6RequestRequired = errors.New("DHCPv6 requires an address or prefix request")
	errDHCPv6PrefixIAID      = errors.New("prefix IAID is required")
	errDHCPv6AddressIAID     = errors.New("address IAID is required")
)

func (module *Module) currentDHCPv6Client(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
) {
	connID := connection.ID.String()
	wantsDHCPv6 := connection.IPv6 != nil && connection.IPv6.DHCP != nil && *connection.IPv6.DHCP &&
		(connection.IPv6.Delegation != nil || connection.IPv6.DHCPv6 != nil)
	ready, readyFound := module.Env.OwnedLinks.Get(connID)
	identity := dhcpv6LinkIdentity(connection, ready, wantsDHCPv6 && readyFound)
	if !module.prepareDHCPv6SessionStart(
		ctx,
		connID,
		connection.Name,
		wantsDHCPv6,
		ready,
		identity,
	) {
		return
	}

	clientConfig, err := dhcpv6PDConfig(connection, ready.ActualName)
	if err != nil {
		module.Env.Delegations.Delete(connection.Name)
		log.ErrorContext(
			ctx,
			"addresses: DHCPv6 configuration invalid",
			"connection_id",
			connID,
			"err",
			err,
		)

		return
	}

	cached, recoveryRejected := module.loadDHCPv6Recovery(ctx, log, connID, ready, clientConfig)
	clientConfig.CachedLease = cached
	addrUpdates, addrErrors, addrDone, subscribed := module.subscribeDHCPv6AddrUpdates(
		ctx,
		log,
		connID,
		connection.Name,
		clientConfig.RequestAddress,
	)
	if !subscribed {
		return
	}

	clientContext, cancel := context.WithCancel(ctx)
	client, err := netif.StartDHCPv6PDClient(clientContext, log, clientConfig)
	if err != nil {
		cancel()
		if addrDone != nil {
			close(addrDone)
		}

		module.Env.Delegations.Delete(connection.Name)
		log.ErrorContext(
			ctx,
			"addresses: DHCPv6 client failed",
			"connection_id",
			connID,
			"err",
			err,
		)

		return
	}

	module.sessionMu.Lock()
	module.nextGeneration++
	session := &dhcpv6Session{
		client:           client,
		cancel:           cancel,
		ready:            ready,
		identity:         identity,
		generation:       module.nextGeneration,
		addrUpdates:      addrUpdates,
		addrErrors:       addrErrors,
		addrDone:         addrDone,
		recoveryPending:  cached != nil,
		recoveryUntil:    dhcpv6RecoveryExpiry(cached),
		cachedLease:      cached,
		recoveryRejected: recoveryRejected,
	}
	module.dhcpv6Sessions[connID] = session
	module.Env.Delegations.Delete(connection.Name)
	module.sessionMu.Unlock()
	module.startDHCPv6Watcher(clientContext, log, connID, connection.Name, session)
}

func (module *Module) prepareDHCPv6SessionStart(
	ctx context.Context,
	connID string,
	ifaceName string,
	wantsDHCPv6 bool,
	ready netif.OwnedLinkResult,
	identity string,
) bool {
	module.sessionMu.Lock()
	previous := module.dhcpv6Sessions[connID]
	if identity == "" {
		if previous != nil {
			previous.cancel()
			delete(module.dhcpv6Sessions, connID)
		}

		module.Env.Delegations.Delete(ifaceName)
		module.sessionMu.Unlock()
		if !wantsDHCPv6 {
			module.deleteRecoveryLease(ctx, connID, netif.LeaseProtocolDHCPv6)
		}

		return false
	}

	if previous != nil && previous.ready.IfIndex == ready.IfIndex &&
		previous.ready.ActualName == ready.ActualName && previous.identity == identity {
		module.publishDHCPv6Lease(ifaceName, previous.client.LastLease())
		module.sessionMu.Unlock()

		return false
	}

	if previous != nil {
		previous.cancel()
		delete(module.dhcpv6Sessions, connID)
	}

	module.sessionMu.Unlock()

	return true
}

func (module *Module) subscribeDHCPv6AddrUpdates(
	ctx context.Context,
	log *slog.Logger,
	connID string,
	ifaceName string,
	requestAddress bool,
) (chan netlink.AddrUpdate, chan error, chan struct{}, bool) {
	if !requestAddress {
		return nil, nil, nil, true
	}

	addrUpdates := make(chan netlink.AddrUpdate, dhcpv6AddrUpdateBufSize)
	addrErrors := make(chan error, 1)
	addrDone := make(chan struct{})
	err := netlink.AddrSubscribeWithOptions(
		addrUpdates,
		addrDone,
		netlink.AddrSubscribeOptions{
			ErrorCallback: func(subscriptionErr error) {
				select {
				case addrErrors <- subscriptionErr:
				default:
				}
			},
		},
	)
	if err != nil {
		close(addrDone)
		module.Env.Delegations.Delete(ifaceName)
		log.ErrorContext(
			ctx,
			"addresses: DHCPv6 address observer failed",
			"connection_id",
			connID,
			"err",
			err,
		)

		return nil, nil, nil, false
	}

	return addrUpdates, addrErrors, addrDone, true
}

func dhcpv6LinkIdentity(
	connection interfaceintent.Connection,
	ready netif.OwnedLinkResult,
	enabled bool,
) string {
	if !enabled || ready.Status != netif.OwnedLinkReady ||
		ready.ConnectionID != connection.ID.String() ||
		ready.Name != connection.Name ||
		ready.IfIndex == 0 {
		return ""
	}

	link, err := netlink.LinkByIndex(ready.IfIndex)
	if err != nil || link.Attrs().Name != ready.ActualName {
		return ""
	}

	attributes := link.Attrs()

	return fmt.Sprintf(
		"%s/%s/%s/%d",
		link.Type(),
		attributes.HardwareAddr,
		attributes.Alias,
		attributes.ParentIndex,
	)
}

func (module *Module) loadDHCPv6Recovery(
	ctx context.Context,
	log *slog.Logger,
	connID string,
	ready netif.OwnedLinkResult,
	config netif.DHCPv6PDConfig,
) (*netif.DHCPv6PDLease, bool) {
	if module.leaseStore == nil {
		return nil, false
	}

	link, err := net.InterfaceByIndex(ready.IfIndex)
	if err != nil {
		log.WarnContext(
			ctx,
			"addresses: DHCPv6 recovery link unavailable",
			"connection_id",
			connID,
			"err",
			err,
		)

		return nil, false
	}

	if link.Name != ready.ActualName {
		log.WarnContext(ctx, "addresses: DHCPv6 recovery link changed", "connection_id", connID)

		return nil, false
	}

	cached, err := module.leaseStore.LoadDHCPv6(connID, link, config)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return cached, false
	}

	log.WarnContext(
		ctx,
		"addresses: DHCPv6 saved lease rejected",
		"connection_id",
		connID,
		"err",
		err,
	)
	if module.deleteRecoveryLease(ctx, connID, netif.LeaseProtocolDHCPv6) {
		module.recordLeasePersistence(connID, ipv6FamilyName, "rejected", err.Error())
	}

	return nil, true
}

func dhcpv6RecoveryExpiry(lease *netif.DHCPv6PDLease) time.Time {
	if lease == nil {
		return time.Time{}
	}

	var expiry time.Time

	for _, prefix := range lease.Prefixes {
		if prefix.ValidUntil.After(expiry) {
			expiry = prefix.ValidUntil
		}
	}

	for _, address := range lease.Addresses {
		if address.ValidUntil.After(expiry) {
			expiry = address.ValidUntil
		}
	}

	return expiry
}

func (module *Module) wakeDHCPv6(iface string) {
	module.sessionMu.Lock()
	var client *netif.DHCPv6PDClient
	connectionID := ""

	for id, session := range module.dhcpv6Sessions {
		if session.ready.Name == iface {
			client, connectionID = session.client, id

			break
		}
	}

	module.sessionMu.Unlock()
	if client == nil {
		return
	}

	module.Log.Info("addresses: DHCPv6 link up", "connection_id", connectionID, "iface", iface)
	client.Wake()
}

func (module *Module) startDHCPv6Watcher(
	ctx context.Context,
	log *slog.Logger,
	connID string,
	iface string,
	session *dhcpv6Session,
) {
	go func() {
		defer func() {
			if session.addrDone != nil {
				close(session.addrDone)
			}

			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					ctx,
					"addresses: DHCPv6 event watcher panicked",
					"connection_id",
					connID,
					"err",
					recovered,
				)
			}

			if ctx.Err() != nil {
				return
			}

			module.sessionMu.Lock()
			if module.dhcpv6Sessions[connID] != session {
				module.sessionMu.Unlock()

				return
			}

			delete(module.dhcpv6Sessions, connID)
			session.cancel()
			module.Env.Delegations.Delete(iface)
			module.sessionMu.Unlock()
			if module.Env.RequestReconcile != nil {
				module.Env.RequestReconcile("dhcpv6 client stopped")
			}
		}()
		module.watchDHCPv6(ctx, connID, iface, session)
	}()
}

func dhcpv6PDConfig(
	connection interfaceintent.Connection,
	iface string,
) (netif.DHCPv6PDConfig, error) {
	delegation := connection.IPv6.Delegation
	duid := ""
	var iaid *uint32
	withoutRA := ""
	requestPrefix := delegation != nil
	hint := netip.Prefix{}
	if delegation != nil {
		duid = delegation.DUID
		iaid = delegation.IAID
		withoutRA = delegation.WithoutRA
		hint = delegation.Hint
	}

	requestAddress := false
	client := connection.IPv6.DHCPv6
	if client == nil {
		client = new(interfaceintent.DHCPv6)
	}

	if client.WithoutRA != "" {
		withoutRA = client.WithoutRA
	}

	if client.DUID != "" {
		duid = client.DUID
	}

	if client.IAPDIAID != nil {
		iaid = client.IAPDIAID
	}

	ianaIAID := client.IANAIAID
	if client.RequestAddress != nil {
		requestAddress = *client.RequestAddress
	}

	if client.RequestPrefix != nil {
		requestPrefix = *client.RequestPrefix
	}

	if !requestAddress && !requestPrefix {
		return netif.DHCPv6PDConfig{}, errDHCPv6RequestRequired
	}

	if requestPrefix && iaid == nil {
		return netif.DHCPv6PDConfig{}, errDHCPv6PrefixIAID
	}

	if requestAddress && ianaIAID == nil {
		return netif.DHCPv6PDConfig{}, errDHCPv6AddressIAID
	}

	decoded, err := hex.DecodeString(strings.ReplaceAll(duid, ":", ""))
	if err != nil {
		slog.Warn(
			"addresses: invalid configured DHCPv6 DUID",
			"connection_id",
			connection.ID,
			"err",
			err,
		)

		return netif.DHCPv6PDConfig{}, fmt.Errorf("decode DUID: %w", err)
	}

	config := netif.DHCPv6PDConfig{
		Iface:          iface,
		DUID:           decoded,
		IAID:           0,
		IANAIAID:       0,
		RequestAddress: requestAddress,
		RequestPrefix:  requestPrefix,
		Hint:           hint,
		Clock:          clock.Real{},
		WaitForRA:      withoutRA == "no",
		CachedLease:    nil,
		UseDNS:         client.UseDNS != nil && *client.UseDNS,
	}
	if iaid != nil {
		config.IAID = *iaid
	}

	if ianaIAID != nil {
		config.IANAIAID = *ianaIAID
	}

	return config, nil
}

func (module *Module) watchDHCPv6(
	ctx context.Context,
	connID string,
	iface string,
	session *dhcpv6Session,
) {
	var expiry <-chan time.Time
	var recoveryDone <-chan struct{}
	if session.recoveryPending {
		deadline := nextDHCPv6RecoveryDeadline(session.cachedLease, module.clock.Now())
		expiry = time.After(max(deadline.Sub(module.clock.Now()), 0))
		recoveryDone = session.client.RecoveryDone()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry:
			lease := session.client.LastLease()
			if len(lease.Prefixes) != 0 || len(lease.Addresses) != 0 {
				expiry = nil
				recoveryDone = nil
				module.completeDHCPv6Recovery(ctx, connID, iface, session)

				continue
			}

			if module.clock.Now().Before(session.recoveryUntil) {
				deadline := nextDHCPv6RecoveryDeadline(session.cachedLease, module.clock.Now())
				expiry = time.After(max(deadline.Sub(module.clock.Now()), 0))
				module.requestLeaseReconcile("dhcpv6 saved association expired")

				continue
			}

			expiry = nil
			recoveryDone = nil
			if module.resolveDHCPv6Recovery(connID, session) {
				module.deleteRecoveryLease(ctx, connID, netif.LeaseProtocolDHCPv6)
				module.requestLeaseReconcile("dhcpv6 saved lease expired")
			}
		case <-recoveryDone:
			expiry = nil
			recoveryDone = nil
			module.completeDHCPv6Recovery(ctx, connID, iface, session)
		case err := <-session.addrErrors:
			module.Log.WarnContext(
				ctx,
				"addresses: DHCPv6 address observer stopped",
				"connection_id",
				connID,
				"err",
				err,
			)

			return
		case update, ok := <-session.addrUpdates:
			if !ok {
				return
			}

			module.declineFailedDHCPv6Address(ctx, connID, session, update)
		case _, ok := <-session.client.Events:
			if !ok {
				return
			}

			module.handleDHCPv6Event(ctx, connID, iface, session)
		}
	}
}

func nextDHCPv6RecoveryDeadline(lease *netif.DHCPv6PDLease, now time.Time) time.Time {
	if lease == nil {
		return now
	}

	var deadline time.Time

	for _, prefix := range lease.Prefixes {
		if prefix.ValidUntil.After(now) &&
			(deadline.IsZero() || prefix.ValidUntil.Before(deadline)) {
			deadline = prefix.ValidUntil
		}
	}

	for _, address := range lease.Addresses {
		if address.ValidUntil.After(now) &&
			(deadline.IsZero() || address.ValidUntil.Before(deadline)) {
			deadline = address.ValidUntil
		}
	}

	if deadline.IsZero() {
		return now
	}

	return deadline
}

func (module *Module) completeDHCPv6Recovery(
	ctx context.Context,
	connID string,
	iface string,
	session *dhcpv6Session,
) {
	module.sessionMu.Lock()
	current := module.dhcpv6Sessions[connID]
	if current != session || current.generation != session.generation || !session.recoveryPending {
		module.sessionMu.Unlock()

		return
	}

	lease := session.client.LastLease()
	module.publishDHCPv6Lease(iface, lease)
	session.recoveryPending = false
	module.sessionMu.Unlock()
	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
		module.deleteRecoveryLease(ctx, connID, netif.LeaseProtocolDHCPv6)
	}

	module.requestLeaseReconcile("dhcpv6 recovery completed")
}

func (module *Module) handleDHCPv6Event(
	ctx context.Context,
	connID string,
	iface string,
	session *dhcpv6Session,
) {
	lease := session.client.LastLease()
	module.sessionMu.Lock()
	current := module.dhcpv6Sessions[connID]
	valid := current == session && current.generation == session.generation
	if valid {
		module.publishDHCPv6Lease(iface, lease)
	}

	module.sessionMu.Unlock()
	if !valid {
		return
	}

	if module.leaseStore != nil {
		if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
			module.deleteRecoveryLease(ctx, connID, netif.LeaseProtocolDHCPv6)
		} else if err := module.leaseStore.SaveDHCPv6(connID, lease); err != nil {
			module.Log.WarnContext(
				ctx,
				"addresses: save DHCPv6 lease failed",
				"connection_id",
				connID,
				"err",
				err,
			)
			module.recordLeasePersistence(connID, ipv6FamilyName, "failed", err.Error())
		} else {
			module.recordLeasePersistence(connID, ipv6FamilyName, "saved", "")
		}
	}

	module.requestLeaseReconcile("dhcpv6 assignment changed")
}

func (module *Module) resolveDHCPv6Recovery(id string, session *dhcpv6Session) bool {
	module.sessionMu.Lock()
	defer module.sessionMu.Unlock()
	current := module.dhcpv6Sessions[id]
	if current != session || current.generation != session.generation || !session.recoveryPending {
		return false
	}

	session.recoveryPending = false

	return true
}

func (module *Module) declineFailedDHCPv6Address(
	ctx context.Context,
	connID string,
	session *dhcpv6Session,
	update netlink.AddrUpdate,
) {
	if update.LinkIndex != session.ready.IfIndex || update.Flags&unix.IFA_F_DADFAILED == 0 {
		return
	}

	prefix, err := netip.ParsePrefix(update.LinkAddress.String())
	if err != nil || !prefix.IsValid() || prefix.Bits() != ipv6HostPrefixBits {
		return
	}

	lease := session.client.LastLease()
	for _, assigned := range lease.Addresses {
		if assigned.Address != prefix.Addr() || !module.clock.Now().Before(assigned.ValidUntil) {
			continue
		}

		if module.queueDHCPv6Decline(connID, session, assigned.Address) {
			module.Log.WarnContext(
				ctx,
				"addresses: DHCPv6 address failed duplicate address detection",
				"connection_id",
				connID,
				"address",
				assigned.Address,
			)
		}

		return
	}
}

func (module *Module) publishDHCPv6Lease(iface string, lease netif.DHCPv6PDLease) {
	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
		module.Env.Delegations.Delete(iface)

		return
	}

	module.Env.Delegations.Set(iface, lease)
}

func (module *Module) delegationAssignments(
	connection interfaceintent.Connection,
) []interfaceintent.Assignment {
	lease, ok := module.Env.Delegations.Get(connection.Name)
	if !ok {
		return nil
	}

	now := module.clock.Now()

	assignments := make([]interfaceintent.Assignment, 0, len(lease.Prefixes))
	for _, prefix := range lease.Prefixes {
		if !now.Before(prefix.ValidUntil) {
			continue
		}

		iaid := lease.IAID
		assignment := interfaceintent.Assignment{
			ConnectionID:   connection.ID,
			Family:         ipv6FamilyName,
			Kind:           interfaceintent.AssignmentDHCPv6IAPD,
			Source:         "dhcpv6",
			Purpose:        "",
			Value:          prefix.Prefix,
			Route:          nil,
			ClientID:       "",
			DNS:            nil,
			DUID:           net.HardwareAddr(lease.DUID).String(),
			IAID:           &iaid,
			AcquiredAt:     lease.AcquiredAt,
			RenewAt:        &lease.RenewAt,
			RebindAt:       &lease.RebindAt,
			PreferredUntil: &prefix.PreferredUntil,
			ValidUntil:     &prefix.ValidUntil,
			Valid:          true,
		}
		assignments = append(assignments, assignment)
	}

	return assignments
}

func (module *Module) localDHCPv6Assignments(
	connection interfaceintent.Connection,
) ([]interfaceintent.Address, []interfaceintent.Assignment) {
	lease, ok := module.Env.Delegations.Get(connection.Name)
	if !ok {
		return nil, nil
	}

	now := module.clock.Now()
	addresses := make([]interfaceintent.Address, 0, len(lease.Addresses))

	assignments := make([]interfaceintent.Assignment, 0, len(lease.Addresses))
	for _, leased := range lease.Addresses {
		if !leaseAddressInstallable(leased.ValidUntil, now) {
			continue
		}

		prefix := netip.PrefixFrom(leased.Address, ipv6HostPrefixBits)
		addresses = append(
			addresses,
			interfaceintent.Address{Prefix: prefix, Purpose: interfaceintent.PurposeLocal},
		)
		iaid := lease.IANAIAID
		assignments = append(
			assignments,
			interfaceintent.Assignment{
				ConnectionID:   connection.ID,
				Family:         ipv6FamilyName,
				Kind:           interfaceintent.AssignmentDHCPv6IANA,
				Source:         "dhcpv6",
				Purpose:        interfaceintent.PurposeLocal,
				Value:          prefix,
				Route:          nil,
				ClientID:       "",
				DNS:            nil,
				DUID:           net.HardwareAddr(lease.DUID).String(),
				IAID:           &iaid,
				AcquiredAt:     lease.AcquiredAt,
				RenewAt:        &lease.IANARenewAt,
				RebindAt:       &lease.IANARebindAt,
				PreferredUntil: &leased.PreferredUntil,
				ValidUntil:     &leased.ValidUntil,
				Valid:          true,
			},
		)
	}

	return addresses, assignments
}

func leaseAddressInstallable(validUntil, now time.Time) bool {
	return validUntil.Sub(now) >= minimumKernelAddressLifetime
}

func (module *Module) dhcpv6State(connection interfaceintent.Connection) (string, string, bool) {
	if connection.IPv6 == nil || connection.IPv6.DHCP == nil || !*connection.IPv6.DHCP {
		return "static", "valid", true
	}

	wantsAddress := false
	wantsPrefix := connection.IPv6.Delegation != nil
	if client := connection.IPv6.DHCPv6; client != nil {
		if client.RequestAddress != nil {
			wantsAddress = *client.RequestAddress
		}

		if client.RequestPrefix != nil {
			wantsPrefix = *client.RequestPrefix
		}
	}

	lease, present := module.Env.Delegations.Get(connection.Name)
	if !present {
		module.sessionMu.Lock()
		session := module.dhcpv6Sessions[connection.ID.String()]
		rejected := session != nil && session.recoveryRejected
		module.sessionMu.Unlock()
		if rejected {
			return "recovery-rejected", "pending", false
		}

		return "acquiring", "pending", false
	}

	now := module.clock.Now()
	hasAddress := false

	for _, address := range lease.Addresses {
		if leaseAddressInstallable(address.ValidUntil, now) {
			hasAddress = true

			break
		}
	}

	hasPrefix := false

	for _, prefix := range lease.Prefixes {
		if now.Before(prefix.ValidUntil) {
			hasPrefix = true

			break
		}
	}

	if !hasAddress && !hasPrefix {
		return "expired", "expired", false
	}

	if wantsAddress && !hasAddress || wantsPrefix && !hasPrefix {
		return "partial", "partial", true
	}

	return "bound", "valid", true
}

func (module *Module) familyDelegations(
	connection interfaceintent.Connection,
	family string,
) []interfaceintent.Assignment {
	if family != ipv6FamilyName {
		return nil
	}

	return module.delegationAssignments(connection)
}
