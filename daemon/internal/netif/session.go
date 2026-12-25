package netif

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/mdlayher/ndp"
)

// RFC 4861 section 6.3.7 and RFC 7559 section 2.1 Router Solicitation bounds.
const (
	ndpInitialRSInterval = 4 * time.Second
	ndpMaxRSInitialCount = 3
	ndpMaxRSInterval     = 3600 * time.Second
)

type raSolicitor interface {
	SolicitRA(ctx context.Context, timeout time.Duration) (*ndp.RouterAdvertisement, error)
	Close() error
}

// DHCPv6 clients validate cached leases and track assignment deadlines.
// For example, they can renew a delegated prefix while acquiring a missing address.

func (client *DHCPv6PDClient) run(ctx context.Context, log *slog.Logger, runtime dhcpv6Runtime) {
	defer close(client.Events)
	defer client.completeRecovery()

	for ctx.Err() == nil {
		link, err := runtime.lookup(runtime.Iface)
		if err != nil {
			log.WarnContext(ctx, "dhcpv6: link unavailable", "iface", runtime.Iface, "err", err)
			if !waitDHCPv6(ctx) {
				return
			}

			continue
		}

		if runtime.WaitForRA &&
			!waitDHCPv6RA(ctx, log, runtime.Iface, link.Index, runtime.RequestAddress) {
			if !waitDHCPv6(ctx) {
				return
			}

			continue
		}

		recovered, solicitMaxRT, err := client.recoverOnLink(ctx, log, runtime, link)
		if err != nil {
			log.WarnContext(
				ctx,
				"dhcpv6: recovery socket unavailable",
				"iface",
				runtime.Iface,
				"err",
				err,
			)
			if !waitDHCPv6(ctx) {
				return
			}

			continue
		}

		client.completeRecovery()
		transport, err := runtime.open(runtime.Iface, dhcpv6TransportOptions()...)
		if err != nil {
			log.WarnContext(ctx, "dhcpv6: socket unavailable", "iface", runtime.Iface, "err", err)
			if !waitDHCPv6(ctx) {
				return
			}

			continue
		}

		client.negotiate(ctx, log, transport, runtime.DHCPv6PDConfig, link, recovered, solicitMaxRT)
		if err := transport.Close(); err != nil {
			log.WarnContext(ctx, "dhcpv6: close socket failed", "err", err)
		}
	}
}

func waitDHCPv6RA(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	linkIndex int,
	requestAddress bool,
) bool {
	raClient, err := OpenRAClientWhenReady(ctx, log, iface)
	if err != nil {
		if ctx.Err() == nil {
			log.WarnContext(ctx, "dhcpv6: RA listener unavailable", "iface", iface, "err", err)
		}

		return false
	}
	defer raClient.Close()

	return waitDHCPv6RAWithSolicitor(
		ctx,
		log,
		iface,
		linkIndex,
		requestAddress,
		raClient,
		net.InterfaceByName,
	)
}

func waitDHCPv6RAWithSolicitor(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	linkIndex int,
	requestAddress bool,
	raClient raSolicitor,
	lookupLink func(string) (*net.Interface, error),
) bool {
	interval := ndpInitialRSInterval
	attempts := 0

	for ctx.Err() == nil {
		link, err := lookupLink(iface)
		if err != nil || link.Index != linkIndex {
			return false
		}

		started := time.Now()
		advertisement, err := raClient.SolicitRA(ctx, interval)
		if err == nil &&
			(advertisement.ManagedConfiguration || (!requestAddress && advertisement.OtherConfiguration)) {
			link, err = lookupLink(iface)

			return err == nil && link.Index == linkIndex && ctx.Err() == nil
		}

		if err != nil && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			log.WarnContext(ctx, "dhcpv6: RA read failed", "iface", iface, "err", err)

			return false
		}

		if err == nil {
			if remaining := interval - time.Since(started); remaining > 0 {
				if !waitDHCPv6Duration(ctx, remaining) {
					return false
				}
			}
		}

		attempts++
		interval = nextDHCPv6RSInterval(attempts, interval)
	}

	return false
}

func nextDHCPv6RSInterval(attempts int, current time.Duration) time.Duration {
	if attempts < ndpMaxRSInitialCount {
		return ndpInitialRSInterval
	}

	return nextDHCPv6RT(current, ndpMaxRSInterval)
}

func (client *DHCPv6PDClient) completeRecoveredDHCPv6(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	solicitMaxRT *time.Duration,
) {
	for ctx.Err() == nil && (config.RequestPrefix && len(
		lease.Prefixes,
	) == 0 || config.RequestAddress && len(lease.Addresses) == 0) {
		if !client.acquireMissingDHCPv6(ctx, log, transport, config, link, lease, solicitMaxRT) {
			return
		}
	}
}

func (client *DHCPv6PDClient) acquireMissingDHCPv6(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	solicitMaxRT *time.Duration,
) bool {
	expired := expireDHCPv6Assignments(*lease, time.Now())
	if len(expired.Prefixes) != len(lease.Prefixes) ||
		len(expired.Addresses) != len(lease.Addresses) {
		*lease = expired
		client.publish(*lease)
	}

	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
		return false
	}

	missing := config
	missing.RequestPrefix = config.RequestPrefix && len(lease.Prefixes) == 0
	missing.RequestAddress = config.RequestAddress && len(lease.Addresses) == 0
	if !missing.RequestPrefix && !missing.RequestAddress {
		return false
	}

	acquireCtx, cancel := context.WithDeadline(ctx, latestDHCPv6Validity(*lease))
	defer cancel()
	// The exchange ends at the next lifetime deadline. This function expires assignments
	// after the exchange and publishes them when they change.
	end := nextDHCPv6Deadline(*lease, time.Now())
	replacement, err := acquireDHCPv6(
		acquireCtx,
		log,
		transport,
		missing,
		link,
		solicitMaxRT,
		nil,
		end,
		0,
		nil,
	)
	expired = expireDHCPv6Assignments(*lease, time.Now())
	changed := len(expired.Prefixes) != len(lease.Prefixes) ||
		len(expired.Addresses) != len(lease.Addresses)
	*lease = expired
	if err != nil {
		if changed {
			client.publish(*lease)
		}

		if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
			return false
		}

		log.WarnContext(
			ctx,
			"dhcpv6: missing association acquisition failed",
			"iface",
			config.Iface,
			"err",
			err,
		)
	} else {
		mergeMissingDHCPv6(lease, replacement, missing)
		client.publish(*lease)
	}

	if !waitDHCPv6(ctx) {
		return false
	}

	return config.RequestPrefix && len(lease.Prefixes) == 0 ||
		config.RequestAddress && len(lease.Addresses) == 0
}

var errDHCPv6RestartRejected = errors.New("DHCPv6 restart assignment rejected")

func compatibleDHCPv6Lease(config DHCPv6PDConfig, link *net.Interface, cached DHCPv6PDLease) bool {
	if !bytes.Equal(
		cached.DUID,
		config.DUID,
	) || cached.IAID != config.IAID || cached.IANAIAID != config.IANAIAID ||
		cached.RequestAddress != config.RequestAddress ||
		cached.RequestPrefix != config.RequestPrefix ||
		cached.Hint != config.Hint ||
		cached.WaitForRA != config.WaitForRA ||
		cached.UseDNS != config.UseDNS ||
		cached.LinkName != link.Name ||
		!bytes.Equal(cached.LinkHardwareAddr, link.HardwareAddr) {
		return false
	}

	if len(cached.ServerID) == 0 || cached.AcquiredAt.IsZero() ||
		cached.AcquiredAt.After(time.Now()) {
		return false
	}

	if _, err := dhcpv6.DUIDFromBytes(cached.ServerID); err != nil {
		return false
	}

	if !config.RequestPrefix && len(cached.Prefixes) != 0 ||
		!config.RequestAddress && len(cached.Addresses) != 0 {
		return false
	}

	return validDHCPv6CachedDeadlines(cached) &&
		time.Now().Before(latestDHCPv6Validity(cached))
}

func validDHCPv6CachedDeadlines(cached DHCPv6PDLease) bool {
	if !cached.UseDNS && len(cached.DNS) != 0 {
		return false
	}

	for _, server := range cached.DNS {
		if !server.Is6() || server.IsUnspecified() || server.IsMulticast() {
			return false
		}
	}

	for _, prefix := range cached.Prefixes {
		if !prefix.Prefix.IsValid() || prefix.ValidUntil.IsZero() ||
			prefix.PreferredUntil.After(prefix.ValidUntil) {
			return false
		}
	}

	if len(cached.Prefixes) != 0 &&
		(cached.RenewAt.IsZero() || !cached.RenewAt.Before(cached.RebindAt)) {
		return false
	}

	for _, address := range cached.Addresses {
		if !address.Address.IsValid() || address.ValidUntil.IsZero() ||
			address.PreferredUntil.After(address.ValidUntil) {
			return false
		}
	}

	if len(cached.Addresses) != 0 &&
		(cached.IANARenewAt.IsZero() || !cached.IANARenewAt.Before(cached.IANARebindAt)) {
		return false
	}

	return true
}

func validateDHCPv6Restart(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	cached DHCPv6PDLease,
	solicitMaxRT *time.Duration,
) (DHCPv6PDLease, error) {
	cached = expireDHCPv6Assignments(cached, time.Now())
	if len(cached.Prefixes) == 0 && len(cached.Addresses) == 0 {
		return DHCPv6PDLease{}, errDHCPv6RestartRejected
	}

	if len(cached.Prefixes) == 0 {
		confirm := config
		confirm.RequestPrefix = false
		reply, err := exchangeDHCPv6Restart(
			ctx,
			log,
			transport,
			confirm,
			dhcpv6.MessageTypeConfirm,
			cached,
			solicitMaxRT,
		)
		if err != nil {
			return DHCPv6PDLease{}, err
		}

		status := reply.Options.Status()
		if status == nil || status.StatusCode != iana.StatusSuccess {
			return DHCPv6PDLease{}, errDHCPv6RestartRejected
		}

		cached = expireDHCPv6Assignments(cached, time.Now())
		if len(cached.Addresses) == 0 {
			return DHCPv6PDLease{}, errDHCPv6RestartRejected
		}

		cached.ServerID = reply.Options.ServerID().ToBytes()
		cached.LinkIndex = link.Index

		return cached, nil
	}

	reply, err := exchangeDHCPv6Restart(
		ctx,
		log,
		transport,
		config,
		dhcpv6.MessageTypeRebind,
		cached,
		solicitMaxRT,
	)
	if err != nil {
		return DHCPv6PDLease{}, err
	}

	validated, err := parseDHCPv6(reply, config, nil, link, nil)
	if err != nil {
		return DHCPv6PDLease{}, errDHCPv6RestartRejected
	}

	return validated, nil
}

func (client *DHCPv6PDClient) servicePrefixWhileAcquiringAddress(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	solicitMaxRT *time.Duration,
	notifiedThrough *time.Time,
) bool {
	now := time.Now()
	*lease = expireDHCPv6Assignments(*lease, now)
	if len(lease.Prefixes) == 0 {
		client.publish(*lease)

		return false
	}

	if now.Before(lease.RenewAt) {
		return false
	}

	rebinding := !now.Before(lease.RebindAt)
	service := client.renewalService(
		log,
		transport,
		config,
		lease,
		reacquireAddress,
		solicitMaxRT,
		notifiedThrough,
	)
	replacement, err := renewDHCPv6(
		ctx,
		log,
		transport,
		config,
		link,
		lease,
		rebinding,
		lease.RebindAt,
		solicitMaxRT,
		service,
	)
	if err != nil {
		log.WarnContext(
			ctx,
			"dhcpv6: prefix renewal during address acquisition failed",
			"iface",
			config.Iface,
			"err",
			err,
		)

		return false
	}

	*lease = replacement
	client.publish(*lease)
	*notifiedThrough = lease.AcquiredAt
	*reacquireAddress = config.RequestAddress && len(lease.Addresses) == 0

	return true
}

func dhcpv6WaitDuration(wait time.Duration, now, deadline time.Time) time.Duration {
	if !deadline.IsZero() {
		wait = min(wait, deadline.Sub(now))
	}

	return wait
}

func waitDHCPv6(ctx context.Context) bool {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (client *DHCPv6PDClient) waitDHCPv6OrDecline(
	ctx context.Context,
	duration time.Duration,
	wake <-chan struct{},
) (netip.Addr, bool, bool) {
	if duration < 0 {
		duration = 0
	}

	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return netip.Addr{}, false, false
	case <-timer.C:
		return netip.Addr{}, true, false
	case address := <-client.declines:
		return address, true, false
	case <-wake:
		return netip.Addr{}, true, true
	}
}

func (client *DHCPv6PDClient) processDHCPv6Decline(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	solicitMaxRT *time.Duration,
	address netip.Addr,
) {
	if !address.IsValid() {
		return
	}

	addresses := make([]DelegatedAddress, 0, len(lease.Addresses))
	found := false

	for _, assigned := range lease.Addresses {
		if assigned.Address == address {
			found = true

			continue
		}

		addresses = append(addresses, assigned)
	}

	if !found {
		return
	}

	lease.Addresses = addresses
	if len(lease.Prefixes)+len(addresses) == 0 {
		lease.DNS = nil
	}

	client.publish(*lease)
	*reacquireAddress = true
	declined := *lease
	declined.Addresses = []DelegatedAddress{
		{Address: address, PreferredUntil: time.Time{}, ValidUntil: time.Time{}},
	}
	timing := dhcpv6Retransmission{
		maxDelay: 0,
		initial:  dhcpv6DeclineTimeout,
		maximum:  0,
		count:    1,
		duration: 0,
		end:      time.Time{},
	}
	if _, err := exchangeDHCPv6(
		ctx,
		log,
		transport,
		config,
		dhcpv6.MessageTypeDecline,
		timing,
		lease.ServerID,
		&declined,
		solicitMaxRT,
		nil,
	); err != nil {
		log.WarnContext(
			ctx,
			"dhcpv6: decline failed",
			"iface",
			config.Iface,
			"address",
			address,
			"err",
			err,
		)
	}
}

func latestDHCPv6Validity(lease DHCPv6PDLease) time.Time {
	var latest time.Time

	for _, prefix := range lease.Prefixes {
		if prefix.ValidUntil.After(latest) {
			latest = prefix.ValidUntil
		}
	}

	for _, address := range lease.Addresses {
		if address.ValidUntil.After(latest) {
			latest = address.ValidUntil
		}
	}

	return latest
}

func nextDHCPv6Deadline(lease DHCPv6PDLease, after time.Time) time.Time {
	var next time.Time

	for _, prefix := range lease.Prefixes {
		for _, deadline := range []time.Time{prefix.PreferredUntil, prefix.ValidUntil} {
			if !deadline.After(after) {
				continue
			}

			if next.IsZero() || deadline.Before(next) {
				next = deadline
			}
		}
	}

	for _, address := range lease.Addresses {
		for _, deadline := range []time.Time{address.PreferredUntil, address.ValidUntil} {
			if deadline.After(after) && (next.IsZero() || deadline.Before(next)) {
				next = deadline
			}
		}
	}

	return next
}

func expireDHCPv6Assignments(lease DHCPv6PDLease, now time.Time) DHCPv6PDLease {
	prefixes := make([]DelegatedPrefix, 0, len(lease.Prefixes))
	for _, prefix := range lease.Prefixes {
		if now.Before(prefix.ValidUntil) {
			prefixes = append(prefixes, prefix)
		}
	}

	addresses := make([]DelegatedAddress, 0, len(lease.Addresses))
	for _, address := range lease.Addresses {
		if now.Before(address.ValidUntil) {
			addresses = append(addresses, address)
		}
	}

	lease.Prefixes = prefixes
	lease.Addresses = addresses
	if len(prefixes)+len(addresses) == 0 {
		lease.DNS = nil
	}

	return lease
}

func dhcpv6AssociationTimers(lease DHCPv6PDLease) (time.Time, time.Time) {
	var renewAt, rebindAt time.Time
	if len(lease.Prefixes) != 0 {
		renewAt, rebindAt = lease.RenewAt, lease.RebindAt
	}

	if len(lease.Addresses) != 0 {
		if renewAt.IsZero() || lease.IANARenewAt.Before(renewAt) {
			renewAt = lease.IANARenewAt
		}

		if rebindAt.IsZero() || lease.IANARebindAt.Before(rebindAt) {
			rebindAt = lease.IANARebindAt
		}
	}

	return renewAt, rebindAt
}
