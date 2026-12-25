package netif

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
)

// DHCPv6PDConfig identifies the DHCPv6 associations on one link.
type DHCPv6PDConfig struct {
	Iface          string
	DUID           []byte
	IAID           uint32
	IANAIAID       uint32
	RequestAddress bool
	RequestPrefix  bool
	Hint           netip.Prefix
	WaitForRA      bool
	UseDNS         bool
	CachedLease    *DHCPv6PDLease
}

// DelegatedPrefix records the server's association and absolute lifetimes.
type DelegatedPrefix struct {
	Prefix         netip.Prefix
	PreferredUntil time.Time
	ValidUntil     time.Time
}

// DelegatedAddress records an assigned address and its absolute lifetimes.
type DelegatedAddress struct {
	Address        netip.Addr
	PreferredUntil time.Time
	ValidUntil     time.Time
}

// DHCPv6PDLease retains protocol metadata for renewal and future recovery.
type DHCPv6PDLease struct {
	LinkName         string
	LinkIndex        int
	LinkHardwareAddr net.HardwareAddr
	DUID             []byte
	IAID             uint32
	IANAIAID         uint32
	ServerID         []byte
	AcquiredAt       time.Time
	RenewAt          time.Time
	RebindAt         time.Time
	IANARenewAt      time.Time
	IANARebindAt     time.Time
	Prefixes         []DelegatedPrefix
	Addresses        []DelegatedAddress
	RequestAddress   bool
	RequestPrefix    bool
	Hint             netip.Prefix
	WaitForRA        bool
	UseDNS           bool
	DNS              []netip.Addr
}

// DHCPv6PDClient negotiates the requested associations in one session.
type DHCPv6PDClient struct {
	mu           sync.RWMutex
	lease        DHCPv6PDLease
	declines     chan netip.Addr
	pending      map[netip.Addr]bool
	done         <-chan struct{}
	recoveryDone chan struct{}
	recoveryOnce sync.Once
	wake         dhcpv6WakeSource
	Events       chan struct{}
}

// DHCPv6PDStore publishes current MWAN-owned DHCPv6 assignments to consumers.
type DHCPv6PDStore struct {
	mu     sync.RWMutex
	leases map[string]DHCPv6PDLease
}

const (
	dhcpv6DeclinesBuffer     = 16
	dhcpv6BackoffFactor      = 2
	dhcpv6MaxRenewBackoff    = 120 * time.Second
	dhcpv6SolMaxRTBytes      = 4
	dhcpv6T1Divisor          = 2
	dhcpv6T2Numerator        = 4
	dhcpv6T2Denominator      = 5
	ipv6AddressBits          = 128
	dhcpv6JitterRangeDivisor = 5
)

var (
	errDHCPv6ConfigRequired     = errors.New("DHCPv6 interface and DUID are required")
	errDHCPv6ResponseIdentity   = errors.New("DHCPv6 response identity mismatch")
	errDHCPv6ServerChanged      = errors.New("DHCPv6 server changed during request")
	errDHCPv6StatusFailure      = errors.New("DHCPv6 status")
	errDHCPv6NoValidAssociation = errors.New("DHCPv6 response has no valid association")
	errDHCPv6DuplicateIAPD      = errors.New("duplicate IA_PD")
	errDHCPv6DuplicateIANA      = errors.New("duplicate IA_NA")
	errDHCPv6NoBinding          = errors.New("DHCPv6 server returned NoBinding")
)

type dhcpv6NoBindingError struct {
	serverID []byte
}

func (err *dhcpv6NoBindingError) Error() string {
	return errDHCPv6NoBinding.Error()
}

func (err *dhcpv6NoBindingError) Unwrap() error {
	return errDHCPv6NoBinding
}

// NewDHCPv6PDStore allocates an empty concurrency-safe DHCPv6PDStore for
// tracking negotiated prefix delegations and IA_NA leases per interface.
//
// All methods clone stored leases on read and write so callers cannot mutate
// shared slices.
//
// Example:
//
//	Input:  empty store initialized during daemon startup
//	Output: thread-safe DHCPv6PDStore ready to hold per-interface leases.
func NewDHCPv6PDStore() *DHCPv6PDStore {
	return &DHCPv6PDStore{mu: sync.RWMutex{}, leases: make(map[string]DHCPv6PDLease)}
}

// Set stores a cloned copy of lease for iface in DHCPv6PDStore when a
// DHCPv6PDClient publishes a new or renewed association.
//
// Subsequent reads through Get return independent clones of this lease.
//
// Example:
//
//	Input:  renewed /56 delegation 2001:db8:100::/56 on enwan0
//	Output: cloned lease stored under enwan0 for status and address modules.
func (store *DHCPv6PDStore) Set(iface string, lease DHCPv6PDLease) {
	store.mu.Lock()
	store.leases[iface] = cloneDHCPv6Lease(lease)
	store.mu.Unlock()
}

// Delete removes the stored DHCPv6 lease for iface when a WAN interface
// shuts down or its lease expires.
//
// Deleting an absent interface name is a safe no-op.
//
// Example:
//
//	Input:  WAN interface enwan0 removed during reload
//	Output: stored DHCPv6 lease entry for enwan0 removed from map.
func (store *DHCPv6PDStore) Delete(iface string) {
	store.mu.Lock()
	delete(store.leases, iface)
	store.mu.Unlock()
}

// Get reads a cloned snapshot of the current DHCPv6 lease for iface from
// DHCPv6PDStore.
//
// Returns (lease, false) when iface has no recorded lease.
//
// Example:
//
//	Input:  status handler reads delegated prefixes for enwan0
//	Output: cloned DHCPv6PDLease and ok=true when enwan0 holds a lease.
func (store *DHCPv6PDStore) Get(iface string) (DHCPv6PDLease, bool) {
	store.mu.RLock()
	lease, ok := store.leases[iface]
	store.mu.RUnlock()

	return cloneDHCPv6Lease(lease), ok
}

// LastLease returns a cloned snapshot of the most recent DHCPv6 association
// published by DHCPv6PDClient.
//
// Callers invoked after receiving on DHCPv6PDClient.Events call LastLease to
// inspect the latest prefixes, addresses, and DNS servers.
//
// Example:
//
//	Input:  Events channel signals lease update on enwan0
//	Output: cloned snapshot of current IA_PD prefixes, IA_NA, and RDNSS.
func (client *DHCPv6PDClient) LastLease() DHCPv6PDLease {
	client.mu.RLock()
	defer client.mu.RUnlock()

	return cloneDHCPv6Lease(client.lease)
}

// DeclineAddress queues an IA_NA address that failed duplicate address
// detection so DHCPv6PDClient sends a DHCPv6 Decline message.
//
// Returns true when address matches an active IA_NA assignment and was
// enqueued; returns false when the address is unknown, already pending, or
// the client context has ended.
//
// Example:
//
//	Input:  IA_NA address 2001:db8::10 fails IPv6 DAD on enwan0
//	Output: true returned and DHCPv6 Decline queued for transmission.
func (client *DHCPv6PDClient) DeclineAddress(address netip.Addr) bool {
	client.mu.Lock()
	found := false

	for _, assigned := range client.lease.Addresses {
		if assigned.Address == address {
			found = true

			break
		}
	}

	if !found || client.pending[address] {
		client.mu.Unlock()

		return false
	}

	client.pending[address] = true
	client.mu.Unlock()
	select {
	case <-client.done:
		client.mu.Lock()
		delete(client.pending, address)
		client.mu.Unlock()

		return false
	case client.declines <- address:
		return true
	}
}

func cloneDHCPv6Lease(lease DHCPv6PDLease) DHCPv6PDLease {
	lease.DUID = bytes.Clone(lease.DUID)
	lease.ServerID = bytes.Clone(lease.ServerID)
	lease.LinkHardwareAddr = bytes.Clone(lease.LinkHardwareAddr)
	lease.Prefixes = append([]DelegatedPrefix(nil), lease.Prefixes...)
	lease.Addresses = append([]DelegatedAddress(nil), lease.Addresses...)
	lease.DNS = append([]netip.Addr(nil), lease.DNS...)

	return lease
}

func (client *DHCPv6PDClient) publish(lease DHCPv6PDLease) {
	client.mu.Lock()

	client.lease = lease
	for address := range client.pending {
		present := false

		for _, assigned := range lease.Addresses {
			if assigned.Address == address {
				present = true

				break
			}
		}

		if !present {
			delete(client.pending, address)
		}
	}

	client.mu.Unlock()
	// The watcher reads the latest lease, so one pending event covers later replacements.
	select {
	case client.Events <- struct{}{}:
	default:
	}
}

// StartDHCPv6PDClient validates config and spawns the background DHCPv6
// client goroutine for prefix delegation and IA_NA acquisition.
//
// It requires a non-empty Iface and valid DUID, defaults RequestPrefix to
// true when neither association type is selected, and validates any
// CachedLease before starting fresh Solicit exchanges until ctx is canceled.
//
// Example:
//
//	Input:  DHCPv6PDConfig for enwan0 requesting a /56 prefix delegation
//	Output: running DHCPv6PDClient publishing delegated prefixes on Events.
func StartDHCPv6PDClient(
	ctx context.Context,
	log *slog.Logger,
	config DHCPv6PDConfig,
) (*DHCPv6PDClient, error) {
	if config.Iface == "" || len(config.DUID) == 0 {
		return nil, errDHCPv6ConfigRequired
	}

	if _, err := dhcpv6.DUIDFromBytes(config.DUID); err != nil {
		log.WarnContext(ctx, "dhcpv6: invalid DUID", "err", err)

		return nil, fmt.Errorf("DHCPv6 DUID: %w", err)
	}

	if !config.RequestAddress && !config.RequestPrefix {
		config.RequestPrefix = true
	}

	if config.CachedLease != nil {
		cached := cloneDHCPv6Lease(*config.CachedLease)
		config.CachedLease = &cached
	}

	var emptyLease DHCPv6PDLease
	client := &DHCPv6PDClient{
		mu:           sync.RWMutex{},
		lease:        emptyLease,
		declines:     make(chan netip.Addr, dhcpv6DeclinesBuffer),
		pending:      make(map[netip.Addr]bool),
		done:         ctx.Done(),
		recoveryDone: make(chan struct{}),
		recoveryOnce: sync.Once{},
		wake:         newDHCPv6WakeSource(receiveDHCPv6Advertisements),
		Events:       make(chan struct{}, 1),
	}
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(ctx, "dhcpv6: client panicked", "err", recovered)
			}
		}()
		client.run(ctx, log, systemDHCPv6Run(config))
	}()

	return client, nil
}

func (client *DHCPv6PDClient) negotiate(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease DHCPv6PDLease,
	solicitMaxRT time.Duration,
) {
	backoff := time.Second
	var notifiedThrough time.Time
	reacquireAddress := false
	if len(lease.Prefixes) != 0 || len(lease.Addresses) != 0 {
		notifiedThrough = time.Now()
		client.completeRecoveredDHCPv6(ctx, log, transport, config, link, &lease, &solicitMaxRT)
	}

	var raWake *dhcpv6RAWake
	defer func() { raWake.stop() }()

	for ctx.Err() == nil {
		raWake = client.updateDHCPv6RAWake(ctx, log, config, lease, raWake)
		if !client.stepNegotiation(
			ctx,
			log,
			transport,
			config,
			link,
			&lease,
			&reacquireAddress,
			&backoff,
			&solicitMaxRT,
			&notifiedThrough,
		) {
			return
		}
	}
}

func (client *DHCPv6PDClient) stepNegotiation(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	backoff *time.Duration,
	solicitMaxRT *time.Duration,
	notifiedThrough *time.Time,
) bool {
	if *reacquireAddress && len(lease.Prefixes) != 0 &&
		client.servicePrefixWhileAcquiringAddress(
			ctx,
			log,
			transport,
			config,
			link,
			lease,
			reacquireAddress,
			solicitMaxRT,
			notifiedThrough,
		) {
		return true
	}

	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 || *reacquireAddress {
		return client.acquireInNegotiation(
			ctx,
			log,
			transport,
			config,
			link,
			lease,
			reacquireAddress,
			backoff,
			solicitMaxRT,
			notifiedThrough,
		)
	}

	now := time.Now()
	validUntil := latestDHCPv6Validity(*lease)
	if client.handleExpiredDHCPv6Lease(now, validUntil, lease, backoff, notifiedThrough) {
		return true
	}

	renewAt, rebindAt := dhcpv6AssociationTimers(*lease)
	if now.Before(renewAt) {
		deadline := nextDHCPv6Deadline(*lease, *notifiedThrough)
		address, ok, _ := client.waitDHCPv6OrDecline(
			ctx,
			dhcpv6WaitDuration(min(renewAt.Sub(now), validUntil.Sub(now)), now, deadline),
			nil,
		)
		if !ok {
			return false
		}

		client.processDHCPv6Decline(
			ctx,
			log,
			transport,
			config,
			lease,
			reacquireAddress,
			solicitMaxRT,
			address,
		)

		return true
	}

	return client.renewInNegotiation(
		ctx,
		log,
		transport,
		config,
		link,
		lease,
		reacquireAddress,
		backoff,
		solicitMaxRT,
		notifiedThrough,
		!now.Before(rebindAt),
		rebindAt,
	)
}

func (client *DHCPv6PDClient) handleExpiredDHCPv6Lease(
	now time.Time,
	validUntil time.Time,
	lease *DHCPv6PDLease,
	backoff *time.Duration,
	notifiedThrough *time.Time,
) bool {
	deadline := nextDHCPv6Deadline(*lease, *notifiedThrough)
	if !deadline.IsZero() && !now.Before(deadline) {
		*lease = expireDHCPv6Assignments(*lease, now)
		client.publish(*lease)
		*notifiedThrough = deadline
		if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
			*backoff = time.Second
		}

		return true
	}

	if !now.Before(validUntil) {
		var emptyLease DHCPv6PDLease
		*lease = emptyLease
		*backoff = time.Second
		client.publish(*lease)

		return true
	}

	return false
}

func (client *DHCPv6PDClient) renewInNegotiation(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	backoff *time.Duration,
	solicitMaxRT *time.Duration,
	notifiedThrough *time.Time,
	rebinding bool,
	rebindAt time.Time,
) bool {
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
		rebindAt,
		solicitMaxRT,
		service,
	)
	if err == nil {
		*lease = replacement
		client.publish(*lease)
		*notifiedThrough = lease.AcquiredAt
		*backoff = time.Second

		return true
	}

	if noBinding, ok := errors.AsType[*dhcpv6NoBindingError](err); ok {
		return client.requestAfterNoBinding(
			ctx,
			log,
			transport,
			config,
			link,
			lease,
			reacquireAddress,
			backoff,
			solicitMaxRT,
			notifiedThrough,
			noBinding.serverID,
		)
	}

	log.WarnContext(
		ctx,
		"dhcpv6: renewal failed",
		"iface",
		config.Iface,
		"rebinding",
		rebinding,
		"err",
		err,
	)
	if errors.Is(err, errDHCPv6ExchangeTimeout) || errors.Is(err, errDHCPv6ExchangeAbandoned) {
		if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
			*backoff = time.Second
		}

		return true
	}

	// Any renewal error other than a timeout or an abandoned exchange ends the exchange
	// early. The backoff spaces the next exchange.
	return client.waitRenewBackoff(
		ctx,
		log,
		transport,
		config,
		lease,
		reacquireAddress,
		backoff,
		solicitMaxRT,
		notifiedThrough,
		rebinding,
	)
}

func (client *DHCPv6PDClient) waitRenewBackoff(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	backoff *time.Duration,
	solicitMaxRT *time.Duration,
	notifiedThrough *time.Time,
	rebinding bool,
) bool {
	_, rebindAt := dhcpv6AssociationTimers(*lease)
	retryDeadline := rebindAt
	if rebinding {
		retryDeadline = latestDHCPv6Validity(*lease)
	}

	now := time.Now()
	deadline := nextDHCPv6Deadline(*lease, *notifiedThrough)
	address, ok, _ := client.waitDHCPv6OrDecline(
		ctx,
		dhcpv6WaitDuration(min(jitterDHCPv6(*backoff), retryDeadline.Sub(now)), now, deadline),
		nil,
	)
	if !ok {
		return false
	}

	client.processDHCPv6Decline(
		ctx,
		log,
		transport,
		config,
		lease,
		reacquireAddress,
		solicitMaxRT,
		address,
	)
	*backoff = min(*backoff*dhcpv6BackoffFactor, dhcpv6MaxRenewBackoff)

	return true
}

func (client *DHCPv6PDClient) requestAfterNoBinding(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	backoff *time.Duration,
	solicitMaxRT *time.Duration,
	notifiedThrough *time.Time,
	serverID []byte,
) bool {
	if len(serverID) == 0 {
		serverID = lease.ServerID
	}

	if len(serverID) == 0 {
		var emptyLease DHCPv6PDLease
		*lease = emptyLease
		*backoff = time.Second
		client.publish(*lease)

		return true
	}

	log.InfoContext(
		ctx,
		"dhcpv6: server returned NoBinding; sending Request",
		"iface",
		config.Iface,
	)
	replacement, err := requestDHCPv6FromServer(
		ctx,
		log,
		transport,
		config,
		serverID,
		link,
		solicitMaxRT,
		lease,
		nil,
		latestDHCPv6Validity(*lease),
	)
	if err == nil {
		*lease = replacement
		*reacquireAddress = config.RequestAddress && len(lease.Addresses) == 0
		client.publish(*lease)
		*notifiedThrough = lease.AcquiredAt
		*backoff = time.Second

		return true
	}

	log.WarnContext(
		ctx,
		"dhcpv6: Request after NoBinding failed",
		"iface",
		config.Iface,
		"err",
		err,
	)
	*backoff = min(*backoff*dhcpv6BackoffFactor, dhcpv6MaxRenewBackoff)

	return ctx.Err() == nil
}

// mergeMissingDHCPv6 keeps the held association and its timers while
// copying missing associations, server ID, and DNS from replacement.
func mergeMissingDHCPv6(lease *DHCPv6PDLease, replacement DHCPv6PDLease, missing DHCPv6PDConfig) {
	if missing.RequestPrefix {
		lease.Prefixes = replacement.Prefixes
		lease.RenewAt = replacement.RenewAt
		lease.RebindAt = replacement.RebindAt
	}

	if missing.RequestAddress {
		lease.Addresses = replacement.Addresses
		lease.IANARenewAt = replacement.IANARenewAt
		lease.IANARebindAt = replacement.IANARebindAt
	}

	lease.ServerID = bytes.Clone(replacement.ServerID)
	lease.DNS = append([]netip.Addr(nil), replacement.DNS...)
}

func (client *DHCPv6PDClient) acquireInNegotiation(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	link *net.Interface,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	backoff *time.Duration,
	solicitMaxRT *time.Duration,
	notifiedThrough *time.Time,
) bool {
	var previous *DHCPv6PDLease
	if *reacquireAddress {
		previous = lease
	}

	// The Solicit exchange ends at the renewal time of the held prefix. If that time has
	// already passed, one transmission runs before the prefix renewal proceeds.
	var end time.Time
	solicitCount := 0
	if len(lease.Prefixes) != 0 {
		now := time.Now()
		end = latestDHCPv6Validity(*lease)
		if lease.RenewAt.After(now) {
			end = earliestDHCPv6Time(end, lease.RenewAt)
		} else {
			solicitCount = 1
		}
	}

	wake := client.solicitWake(*lease)
	replacement, err := acquireDHCPv6(
		ctx,
		log,
		transport,
		config,
		link,
		solicitMaxRT,
		previous,
		end,
		solicitCount,
		wake,
	)
	if errors.Is(err, errDHCPv6ExchangeWoken) {
		log.InfoContext(ctx, "dhcpv6: Solicit schedule restarted", "iface", config.Iface)
		*backoff = time.Second

		return true
	}

	if err != nil {
		log.WarnContext(ctx, "dhcpv6: acquisition failed", "iface", config.Iface, "err", err)
	} else {
		*lease = replacement
		*reacquireAddress = config.RequestAddress && len(lease.Addresses) == 0
		client.publish(*lease)
		*notifiedThrough = lease.AcquiredAt
		if !*reacquireAddress {
			*backoff = time.Second

			return true
		}
	}

	return client.waitAcquireBackoff(
		ctx,
		log,
		transport,
		config,
		lease,
		reacquireAddress,
		backoff,
		solicitMaxRT,
		wake,
	)
}

func (client *DHCPv6PDClient) waitAcquireBackoff(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	lease *DHCPv6PDLease,
	reacquireAddress *bool,
	backoff *time.Duration,
	solicitMaxRT *time.Duration,
	wake <-chan struct{},
) bool {
	wait := min(jitterDHCPv6(*backoff), *solicitMaxRT)
	if len(lease.Prefixes) != 0 {
		now := time.Now()
		wait = min(wait, latestDHCPv6Validity(*lease).Sub(now))
		if lease.RenewAt.After(now) {
			wait = min(wait, lease.RenewAt.Sub(now))
		}
	}

	log.InfoContext(
		ctx,
		"dhcpv6: Client schedules backoff before next Solicit exchange",
		"iface",
		config.Iface,
		"wait",
		wait,
	)
	address, ok, woken := client.waitDHCPv6OrDecline(ctx, wait, wake)
	if !ok {
		return false
	}

	if woken {
		log.InfoContext(ctx, "dhcpv6: Solicit schedule restarted", "iface", config.Iface)
		*backoff = time.Second

		return true
	}

	client.processDHCPv6Decline(
		ctx,
		log,
		transport,
		config,
		lease,
		reacquireAddress,
		solicitMaxRT,
		address,
	)
	*backoff = min(*backoff*dhcpv6BackoffFactor, *solicitMaxRT)

	return true
}

func configureDHCPv6Message(
	message *dhcpv6.Message,
	config DHCPv6PDConfig,
	messageType dhcpv6.MessageType,
	previous *DHCPv6PDLease,
) {
	message.MessageType = messageType
	message.AddOption(dhcpv6.OptElapsedTime(0))
	requested := []dhcpv6.OptionCode{dhcpv6.OptionSolMaxRT}
	if config.UseDNS {
		requested = append(requested, dhcpv6.OptionDNSRecursiveNameServer)
	}

	message.AddOption(dhcpv6.OptRequestedOption(requested...))
	if config.RequestPrefix && messageType != dhcpv6.MessageTypeDecline {
		var iaid [4]byte
		binary.BigEndian.PutUint32(iaid[:], config.IAID)
		var prefixes []*dhcpv6.OptIAPrefix
		if previous != nil {
			for _, prefix := range previous.Prefixes {
				if time.Now().Before(prefix.ValidUntil) {
					prefixes = append(
						prefixes,
						&dhcpv6.OptIAPrefix{Prefix: prefixToIPNet(prefix.Prefix)},
					)
				}
			}
		} else if config.Hint.IsValid() {
			prefixes = append(prefixes, &dhcpv6.OptIAPrefix{Prefix: prefixToIPNet(config.Hint)})
		}

		dhcpv6.WithIAPD(iaid, prefixes...)(message)
	}

	if config.RequestAddress {
		var iaid [4]byte
		binary.BigEndian.PutUint32(iaid[:], config.IANAIAID)
		association := &dhcpv6.OptIANA{IaId: iaid}
		if previous != nil {
			for _, address := range previous.Addresses {
				if messageType == dhcpv6.MessageTypeDecline ||
					time.Now().Before(address.ValidUntil) {
					association.Options.Add(&dhcpv6.OptIAAddress{
						IPv6Addr: net.IP(address.Address.AsSlice()),
					})
				}
			}
		}

		message.AddOption(association)
	}
}

func updateDHCPv6SolMaxRT(message *dhcpv6.Message, solicitMaxRT *time.Duration) {
	option := message.GetOneOption(dhcpv6.OptionSolMaxRT)
	if option == nil {
		return
	}

	data := option.ToBytes()
	if len(data) != dhcpv6SolMaxRTBytes {
		return
	}

	seconds := binary.BigEndian.Uint32(data)
	if seconds < 60 || seconds > 86400 {
		return
	}

	*solicitMaxRT = time.Duration(seconds) * time.Second
}

func jitterDHCPv6(duration time.Duration) time.Duration {
	value, err := rand.Int(rand.Reader, big.NewInt(int64(duration/dhcpv6JitterRangeDivisor)))
	if err != nil {
		return duration
	}

	return duration + time.Duration(value.Int64()) - duration/dhcpv6JitterDivisor
}
