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
	"github.com/insomniacslk/dhcp/iana"
	internalclock "goodkind.io/mwan/daemon/internal/clock"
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
	Clock          internalclock.Clock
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
)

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
//	Input:  renewed /56 delegation 2001:db8:100::/56 on enatt0
//	Output: cloned lease stored under enatt0 for status and address modules.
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
//	Input:  WAN interface enatt0 removed during reload
//	Output: stored DHCPv6 lease entry for enatt0 removed from map.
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
//	Input:  status handler reads delegated prefixes for enatt0
//	Output: cloned DHCPv6PDLease and ok=true when enatt0 holds a lease.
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
//	Input:  Events channel signals lease update on enatt0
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
//	Input:  IA_NA address 2001:db8::10 fails IPv6 DAD on enatt0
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
//	Input:  DHCPv6PDConfig for enatt0 requesting a /56 prefix delegation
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

	if config.Clock == nil {
		config.Clock = realClock{}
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
		notifiedThrough = config.Clock.Now()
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

	now := config.Clock.Now()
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
	_, rebindAt = dhcpv6AssociationTimers(*lease)
	retryDeadline := rebindAt
	if rebinding {
		retryDeadline = latestDHCPv6Validity(*lease)
	}

	now := config.Clock.Now()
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
		now := config.Clock.Now()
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
		now := config.Clock.Now()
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
				if config.Clock.Now().Before(prefix.ValidUntil) {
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
					config.Clock.Now().Before(address.ValidUntil) {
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

func parseDHCPv6(
	message *dhcpv6.Message,
	config DHCPv6PDConfig,
	expectedServer []byte,
	link *net.Interface,
	previous *DHCPv6PDLease,
) (DHCPv6PDLease, error) {
	server := message.Options.ServerID()
	client := message.Options.ClientID()
	if server == nil || client == nil || !bytes.Equal(client.ToBytes(), config.DUID) {
		return DHCPv6PDLease{}, errDHCPv6ResponseIdentity
	}

	if len(expectedServer) != 0 && !bytes.Equal(server.ToBytes(), expectedServer) {
		return DHCPv6PDLease{}, errDHCPv6ServerChanged
	}

	if status := message.Options.Status(); status != nil &&
		status.StatusCode != iana.StatusSuccess {
		slog.Warn(
			"dhcpv6: server returned error status",
			"iface",
			config.Iface,
			"status",
			status.StatusCode,
			"err",
			errDHCPv6StatusFailure,
		)

		return DHCPv6PDLease{}, fmt.Errorf("%w %s", errDHCPv6StatusFailure, status.StatusCode)
	}

	now := config.Clock.Now()
	lease := DHCPv6PDLease{
		LinkName:         link.Name,
		LinkIndex:        link.Index,
		LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
		DUID:             bytes.Clone(config.DUID),
		IAID:             config.IAID,
		IANAIAID:         config.IANAIAID,
		ServerID:         server.ToBytes(),
		AcquiredAt:       now,
		RenewAt:          time.Time{},
		RebindAt:         time.Time{},
		IANARenewAt:      time.Time{},
		IANARebindAt:     time.Time{},
		Prefixes:         nil,
		Addresses:        nil,
		RequestAddress:   config.RequestAddress,
		RequestPrefix:    config.RequestPrefix,
		Hint:             config.Hint,
		WaitForRA:        config.WaitForRA,
		UseDNS:           config.UseDNS,
		DNS:              nil,
	}
	lease.DNS = dhcpv6DNS(message, config.UseDNS)
	responded := false
	if config.RequestPrefix {
		var err error
		lease.Prefixes, lease.RenewAt, lease.RebindAt, responded, err = parseDHCPv6PrefixAssociation(
			message,
			config.IAID,
			previous,
			now,
		)
		if err != nil {
			return DHCPv6PDLease{}, err
		}
	}

	if config.RequestAddress {
		var addressResponded bool
		var err error
		lease.Addresses, lease.IANARenewAt, lease.IANARebindAt, addressResponded, err = parseDHCPv6AddressAssociation(
			message,
			config.IANAIAID,
			previous,
			now,
		)
		if err != nil {
			return DHCPv6PDLease{}, err
		}

		responded = responded || addressResponded
	}

	lease = expireDHCPv6Assignments(lease, now)
	if len(lease.Prefixes) == 0 && len(lease.Addresses) == 0 {
		if previous != nil && responded {
			return lease, nil
		}

		return DHCPv6PDLease{}, errDHCPv6NoValidAssociation
	}

	return lease, nil
}

func parseDHCPv6PrefixAssociation(
	message *dhcpv6.Message,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
) ([]DelegatedPrefix, time.Time, time.Time, bool, error) {
	return parseDHCPv6Association(
		message.Options.IAPD(),
		iaid,
		previous,
		now,
		func(option *dhcpv6.OptIAPD) [4]byte { return option.IaId },
		previousDHCPv6Prefixes,
		readDHCPv6Prefixes,
		func() error { return errDHCPv6DuplicateIAPD },
	)
}

func parseDHCPv6AddressAssociation(
	message *dhcpv6.Message,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
) ([]DelegatedAddress, time.Time, time.Time, bool, error) {
	return parseDHCPv6Association(
		message.Options.IANA(),
		iaid,
		previous,
		now,
		func(option *dhcpv6.OptIANA) [4]byte { return option.IaId },
		previousDHCPv6Addresses,
		readDHCPv6Addresses,
		func() error { return errDHCPv6DuplicateIANA },
	)
}

func previousDHCPv6Prefixes(previous *DHCPv6PDLease) ([]DelegatedPrefix, time.Time, time.Time) {
	return previous.Prefixes, previous.RenewAt, previous.RebindAt
}

func previousDHCPv6Addresses(previous *DHCPv6PDLease) ([]DelegatedAddress, time.Time, time.Time) {
	return previous.Addresses, previous.IANARenewAt, previous.IANARebindAt
}

func readDHCPv6Prefixes(option *dhcpv6.OptIAPD, now time.Time) (
	[]DelegatedPrefix,
	time.Time,
	time.Time,
) {
	return readDHCPv6Assignments(
		option.Options.Status(),
		now,
		option.T1,
		option.T2,
		func() ([]DelegatedPrefix, time.Duration) { return acceptedDHCPv6Prefixes(option, now) },
	)
}

func readDHCPv6Addresses(option *dhcpv6.OptIANA, now time.Time) (
	[]DelegatedAddress,
	time.Time,
	time.Time,
) {
	return readDHCPv6Assignments(
		option.Options.Status(),
		now,
		option.T1,
		option.T2,
		func() ([]DelegatedAddress, time.Duration) { return acceptedDHCPv6Addresses(option, now) },
	)
}

type dhcpv6Assignment interface {
	DelegatedPrefix | DelegatedAddress
}

func parseDHCPv6Association[Option *dhcpv6.OptIAPD | *dhcpv6.OptIANA, Assignment dhcpv6Assignment](
	options []Option,
	iaid uint32,
	previous *DHCPv6PDLease,
	now time.Time,
	optionIAID func(option Option) [4]byte,
	readPrevious func(lease *DHCPv6PDLease) ([]Assignment, time.Time, time.Time),
	readOption func(option Option, now time.Time) ([]Assignment, time.Time, time.Time),
	duplicateError func() error,
) ([]Assignment, time.Time, time.Time, bool, error) {
	var association Option

	for _, candidate := range options {
		encodedIAID := optionIAID(candidate)
		if binary.BigEndian.Uint32(encodedIAID[:]) != iaid {
			continue
		}

		if association != nil {
			return nil, time.Time{}, time.Time{}, false, duplicateError()
		}

		association = candidate
	}

	if association != nil {
		assignments, renewAt, rebindAt := readOption(association, now)

		return assignments, renewAt, rebindAt, true, nil
	}

	if previous == nil {
		return nil, time.Time{}, time.Time{}, false, nil
	}

	const renewDelay = 30 * time.Second
	assignments, renewAt, rebindAt := readPrevious(previous)
	if minimumRenewAt := now.Add(renewDelay); renewAt.Before(minimumRenewAt) {
		renewAt = minimumRenewAt
	}

	return append([]Assignment(nil), assignments...), renewAt, rebindAt, false, nil
}

func readDHCPv6Assignments[Assignment dhcpv6Assignment](
	status *dhcpv6.OptStatusCode,
	now time.Time,
	renewAfter time.Duration,
	rebindAfter time.Duration,
	accept func() ([]Assignment, time.Duration),
) ([]Assignment, time.Time, time.Time) {
	if !successfulDHCPv6Status(status) {
		return nil, time.Time{}, time.Time{}
	}

	assignments, shortest := accept()
	if shortest == 0 {
		return nil, time.Time{}, time.Time{}
	}

	renewAt, rebindAt := dhcpv6Timers(now, renewAfter, rebindAfter, shortest)

	return assignments, renewAt, rebindAt
}

func successfulDHCPv6Status(status *dhcpv6.OptStatusCode) bool {
	return status == nil || status.StatusCode == iana.StatusSuccess
}

func dhcpv6Timers(
	now time.Time,
	renewAfter time.Duration,
	rebindAfter time.Duration,
	shortest time.Duration,
) (time.Time, time.Time) {
	if renewAfter <= 0 || rebindAfter <= 0 || renewAfter >= rebindAfter ||
		rebindAfter >= shortest {
		renewAfter = shortest / dhcpv6T1Divisor
		rebindAfter = shortest * dhcpv6T2Numerator / dhcpv6T2Denominator
	}

	return now.Add(renewAfter), now.Add(rebindAfter)
}

func acceptedDHCPv6Addresses(
	association *dhcpv6.OptIANA,
	now time.Time,
) ([]DelegatedAddress, time.Duration) {
	var addresses []DelegatedAddress
	shortest := time.Duration(0)

	for _, value := range association.Options.Addresses() {
		if value.PreferredLifetime < 0 || value.ValidLifetime <= 0 ||
			value.PreferredLifetime > value.ValidLifetime {
			continue
		}

		if !successfulDHCPv6Status(value.Options.Status()) {
			continue
		}

		address, ok := netip.AddrFromSlice(value.IPv6Addr)
		if !ok || !address.Is6() || address.Is4In6() || address.IsMulticast() ||
			address.IsUnspecified() ||
			address.IsLinkLocalUnicast() {
			continue
		}

		addresses = append(
			addresses,
			DelegatedAddress{
				Address:        address,
				PreferredUntil: now.Add(value.PreferredLifetime),
				ValidUntil:     now.Add(value.ValidLifetime),
			},
		)
		if shortest == 0 || value.ValidLifetime < shortest {
			shortest = value.ValidLifetime
		}
	}

	return addresses, shortest
}

func acceptedDHCPv6Prefixes(
	association *dhcpv6.OptIAPD,
	now time.Time,
) ([]DelegatedPrefix, time.Duration) {
	var prefixes []DelegatedPrefix
	shortest := time.Duration(0)

	for _, value := range association.Options.Prefixes() {
		if value.Prefix == nil || value.PreferredLifetime < 0 || value.ValidLifetime <= 0 ||
			value.PreferredLifetime > value.ValidLifetime {
			continue
		}

		if status := value.Options.Status(); status != nil &&
			status.StatusCode != iana.StatusSuccess {
			continue
		}

		prefix, err := netip.ParsePrefix(value.Prefix.String())
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() > 64 {
			continue
		}

		prefixes = append(
			prefixes,
			DelegatedPrefix{
				Prefix:         prefix.Masked(),
				PreferredUntil: now.Add(value.PreferredLifetime),
				ValidUntil:     now.Add(value.ValidLifetime),
			},
		)
		if shortest == 0 || value.ValidLifetime < shortest {
			shortest = value.ValidLifetime
		}
	}

	return prefixes, shortest
}

func prefixToIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   net.IP(prefix.Addr().AsSlice()),
		Mask: net.CIDRMask(prefix.Bits(), ipv6AddressBits),
	}
}

func jitterDHCPv6(duration time.Duration) time.Duration {
	value, err := rand.Int(rand.Reader, big.NewInt(int64(duration/dhcpv6JitterRangeDivisor)))
	if err != nil {
		return duration
	}

	return duration + time.Duration(value.Int64()) - duration/dhcpv6JitterDivisor
}
