package netif

// DHCPClient implements the RFC 2131 DHCPv4 client state machine on one WAN
// interface, including acquisition, INIT-REBOOT recovery, and lease renewal.
//
// For example, after acquiring 198.51.100.100/24 on enwan0 with a 1-hour
// lease, DHCPClient publishes a LeaseBound event and schedules renewal at T1.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
)

// DHCPConfig configures the async DHCPv4 client.
type DHCPConfig struct {
	Iface              string        // Iface identifies the link on which the client sends DHCPv4 packets.
	InitialBackoff     time.Duration // InitialBackoff sets the delay before the first acquisition retry.
	MaxBackoff         time.Duration // MaxBackoff limits delays between acquisition retries.
	DiscoverTimeout    time.Duration // DiscoverTimeout limits each DISCOVER attempt.
	RetransmitTimeout  time.Duration // RetransmitTimeout sets the initial retry wait.
	RequestTimeout     time.Duration // RequestTimeout limits each REQUEST attempt.
	RenewTimeout       time.Duration // RenewTimeout limits each RENEW attempt.
	MinimumRenewalWait time.Duration // MinimumRenewalWait limits how often silent renewal attempts repeat.
	ClientID           []byte        // ClientID contains the complete DHCP option 61 payload.
	CachedLease        *LeaseInfo    // CachedLease supplies an assignment for INIT-REBOOT.
	RestartWindow      time.Duration // RestartWindow delays a recovery DISCOVER; zero selects one minute.
}

const (
	defaultDHCPRestartWindow  = time.Minute
	dhcpMinimumRetransmitWait = time.Minute
)

// LeaseState is the simplified RFC 2131 client state machine.
type LeaseState int

// LeaseState values mirror the DHCPv4 client state transitions we emit.
const (
	LeaseInit LeaseState = iota
	LeaseSelecting
	LeaseRequesting
	LeaseBound
	LeaseRenewing
	LeaseRebinding
	LeaseExpired
)

// String formats LeaseState as an uppercase RFC 2131 state token for logs
// and status reports.
//
// Recognized states return INIT, SELECTING, REQUESTING, BOUND, RENEWING,
// REBINDING, or EXPIRED; any unknown value formats as UNKNOWN(<n>).
//
// Example:
//
//	Input:  LeaseBound after DHCPv4 ACK on enwan0
//	Output: "BOUND".
func (s LeaseState) String() string {
	switch s {
	case LeaseInit:
		return "INIT"
	case LeaseSelecting:
		return "SELECTING"
	case LeaseRequesting:
		return "REQUESTING"
	case LeaseBound:
		return "BOUND"
	case LeaseRenewing:
		return "RENEWING"
	case LeaseRebinding:
		return "REBINDING"
	case LeaseExpired:
		return "EXPIRED"
	default:
		return "UNKNOWN"
	}
}

// LeaseRoute is one route accepted from a DHCPv4 ACK.
type LeaseRoute struct {
	Destination *net.IPNet
	Gateway     net.IP
}

// LeaseInfo is one snapshot of the DHCP client state.
type LeaseInfo struct {
	State             LeaseState
	LinkIndex         int
	LinkHardwareAddr  net.HardwareAddr
	InvalidationEpoch uint64
	IP                net.IP // YourIPAddr from ACK; CIDR prefix from SubnetMask
	PrefixLen         int    // bits of subnet mask; 0 when unknown
	Gateway           net.IP // default router from option 121 or option 3
	Routes            []LeaseRoute
	DNS               []netip.Addr
	Server            net.IP        // DHCP server identifier
	LeaseTime         time.Duration // option 51
	AcquiredAt        time.Time     // ACK reception time
	RenewAt           time.Time
	RebindAt          time.Time
	ExpiresAt         time.Time
	Err               error // populated when State is non-bound and we hit an error
}

func leaseState(state LeaseState, acquired time.Time, err error) LeaseInfo {
	var info LeaseInfo

	info.State = state
	info.AcquiredAt = acquired
	info.Err = err

	return info
}

const dhcpBackoffMultiplier = 2

var (
	errSavedLeaseExpiredBeforeValidation = errors.New("saved DHCP lease expired before validation")
	errSavedLeaseExpired                 = errors.New("saved DHCP lease expired")
	errSavedAddressReplaced              = errors.New(
		"saved DHCP address replaced by a different address",
	)
	errDHCPInterfaceChangedSocketOpen = errors.New("DHCP interface changed during socket open")
	errDHCPInterfaceChangedAcquire    = errors.New("DHCP interface changed during acquisition")
)

// MatchesLink verifies that this DHCPv4 lease was acquired on the current
// kernel interface named iface during restart lease recovery.
//
// It compares LeaseInfo.LinkIndex and LeaseInfo.LinkHardwareAddr against the
// live interface from [net.InterfaceByName]. Lookup errors are logged and
// returned wrapped.
//
// Example:
//
//	Input:  saved lease for enwan0 index 4 MAC 02:00:00:00:00:01
//	Output: true when kernel interface enwan0 matches index 4 and that MAC.
func (l LeaseInfo) MatchesLink(iface string) (bool, error) {
	return l.matchesLink(iface, net.InterfaceByName)
}

// String formats a compact single-line summary of the DHCPv4 lease state
// for structured slog fields and diagnostics.
//
// When LeaseInfo.IP is nil it prints state and error; otherwise it prints
// state, CIDR address, gateway, server, and lease duration.
//
// Example:
//
//	Input:  bound lease 198.51.100.10/24 via 198.51.100.1 on enwan0
//	Output: "state=BOUND ip=198.51.100.10/24 gw=198.51.100.1 ...".
func (l LeaseInfo) String() string {
	if l.IP == nil {
		return fmt.Sprintf("state=%s err=%v", l.State, l.Err)
	}

	return fmt.Sprintf(
		"state=%s ip=%s/%d gw=%v server=%v lease=%s",
		l.State,
		l.IP,
		l.PrefixLen,
		l.Gateway,
		l.Server,
		l.LeaseTime,
	)
}

func (l LeaseInfo) matchesLink(
	iface string,
	lookup func(string) (*net.Interface, error),
) (bool, error) {
	link, err := lookup(iface)
	if err != nil {
		slog.Warn("dhcp: interface lookup failed", "iface", iface, "err", err)

		return false, fmt.Errorf("find DHCP interface %s: %w", iface, err)
	}

	return l.LinkIndex > 0 && l.LinkIndex == link.Index &&
		bytes.Equal(l.LinkHardwareAddr, link.HardwareAddr), nil
}

// DHCPClient runs a long-lived DHCPv4 state machine in its own goroutine.
// Events publishes the current assignment or its withdrawal.
type DHCPClient struct {
	cfg           DHCPConfig
	log           *slog.Logger
	mu            sync.Mutex
	last          LeaseInfo
	origin        LeaseInfo
	epoch         uint64
	expiryPending bool
	linkDownSeen  bool
	linkChanged   chan struct{}
	lookupLink    func(string) (*net.Interface, error)
	openClient    func(*LeaseInfo, ...nclient4.ClientOpt) (*nclient4.Client, error)
	backoffJitter func(time.Duration) time.Duration

	Events chan LeaseInfo
}

// dhcpLease records the first request time for lease deadline calculations.
type dhcpLease struct {
	lease       *nclient4.Lease
	requestedAt time.Time
}

var errDHCPInterfaceChanged = errors.New("DHCP interface changed during exchange")

// StartDHCPClient starts a background DHCPv4 client goroutine for one WAN
// interface using the host wall clock.
//
// Cancel ctx to stop the client; the first event arrives after a valid ACK.
//
// Example:
//
//	Input:  DHCPConfig for enwan0 started during WAN controller boot
//	Output: running DHCPClient publishing bound leases on Events.
func StartDHCPClient(
	ctx context.Context,
	log *slog.Logger,
	cfg DHCPConfig,
) *DHCPClient {
	cfg = normalizeDHCPConfig(cfg)

	client := &DHCPClient{
		cfg:           cfg,
		log:           log.With("component", "dhcp", "iface", cfg.Iface),
		mu:            sync.Mutex{},
		last:          leaseState(LeaseInit, time.Time{}, nil),
		origin:        leaseState(LeaseInit, time.Time{}, nil),
		epoch:         0,
		expiryPending: false,
		linkDownSeen:  false,
		linkChanged:   make(chan struct{}, 1),
		lookupLink:    net.InterfaceByName,
		openClient:    dhcpPacketClient(cfg.Iface),
		backoffJitter: randomDHCPJitter,
		Events:        make(chan LeaseInfo, 1),
	}

	go func() {
		defer func() {
			recovered := recover()
			if recovered == nil {
				return
			}

			client.log.ErrorContext(ctx, "dhcp: run panicked", "err", fmt.Sprint(recovered))
		}()

		client.run(ctx)
	}()

	return client
}

// LastLease returns a cloned snapshot of the most recent LeaseInfo acquired
// by DHCPClient for status endpoints and health checks.
//
// Returns a zero LeaseInfo before the first ACK. Hardware address and DNS
// slices are cloned under DHCPClient.mu so callers cannot mutate state.
//
// Example:
//
//	Input:  status check on enwan0 after DHCPv4 ACK
//	Output: cloned LeaseInfo with IP 198.51.100.10/24 and DNS servers.
func (c *DHCPClient) LastLease() LeaseInfo {
	c.mu.Lock()
	defer c.mu.Unlock()

	last := c.last
	last.LinkHardwareAddr = append(net.HardwareAddr(nil), last.LinkHardwareAddr...)
	last.DNS = slices.Clone(last.DNS)

	return last
}

// LinkChanged wakes a bound or acquiring DHCPClient when netlink reports a
// link-state transition on its WAN interface.
//
// Uses a non-blocking send so monitor callbacks never stall; redundant
// signals coalesce into a single wakeup.
//
// Example:
//
//	Input:  enwan0 regains carrier after an ISP modem reboot
//	Output: DHCPClient wakes immediately to verify or reacquire its lease.
func (c *DHCPClient) LinkChanged() {
	select {
	case c.linkChanged <- struct{}{}:
	default:
	}
}

// LinkDown marks that the DHCPv4 WAN interface lost carrier so the client
// forces lease verification when carrier returns.
//
// Safe to call concurrently from netlink monitor callbacks.
//
// Example:
//
//	Input:  netlink monitor observes carrier loss on enwan0
//	Output: linkDownSeen latched so next LinkChanged triggers verification.
func (c *DHCPClient) LinkDown() {
	c.mu.Lock()
	c.linkDownSeen = true
	c.mu.Unlock()
}

// VerifyLease forces DHCPClient to verify its current lease immediately,
// matching the behavior of an interface bounce.
//
// Marks the link as having bounced via LinkDown and wakes the client loop
// via LinkChanged.
//
// Example:
//
//	Input:  operator reloads network configuration for enwan0
//	Output: DHCPClient immediately initiates DHCPREQUEST verification.
func (c *DHCPClient) VerifyLease() {
	c.LinkDown()
	c.LinkChanged()
}

func (c *DHCPClient) takeLinkDown() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	linkDownSeen := c.linkDownSeen
	c.linkDownSeen = false

	return linkDownSeen
}

func (c *DHCPClient) emit(info LeaseInfo) {
	c.mu.Lock()
	if info.State == LeaseExpired {
		c.epoch++
	}

	info.InvalidationEpoch = c.epoch
	info.LinkIndex = c.origin.LinkIndex
	info.LinkHardwareAddr = append(net.HardwareAddr(nil), c.origin.LinkHardwareAddr...)
	info.DNS = slices.Clone(info.DNS)
	c.last = info

	info.DNS = slices.Clone(info.DNS)
	if info.State == LeaseBound || info.State == LeaseRenewing ||
		info.State == LeaseRebinding || info.State == LeaseExpired {
		select {
		case c.Events <- info:
		default:
			select {
			case <-c.Events:
			default:
			}

			select {
			case c.Events <- info:
			default:
			}
		}
	}

	c.mu.Unlock()
	c.log.Debug("dhcp: state transition", "info", info.String())
}

func (c *DHCPClient) captureOrigin() error {
	link, err := c.lookupLink(c.cfg.Iface)
	if err != nil {
		c.log.Warn("dhcp: interface lookup failed", "err", err)

		return fmt.Errorf("find DHCP interface: %w", err)
	}

	c.mu.Lock()
	c.origin.LinkIndex = link.Index
	c.origin.LinkHardwareAddr = append(net.HardwareAddr(nil), link.HardwareAddr...)
	c.mu.Unlock()

	return nil
}

func (c *DHCPClient) originMatches() bool {
	c.mu.Lock()
	origin := c.origin
	c.mu.Unlock()
	matches, err := origin.matchesLink(c.cfg.Iface, c.lookupLink)

	return err == nil && matches
}

func (c *DHCPClient) run(ctx context.Context) {
	logger := c.log.With("goroutine", "dhcp")
	backoff := c.cfg.InitialBackoff
	cached := c.cfg.CachedLease

	if cached != nil {
		if lease := c.recoverLease(ctx, *cached); lease != nil {
			c.bound(ctx, logger, lease)
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}

		select {
		case <-c.linkChanged:
		default:
		}

		c.takeLinkDown()

		lease, err := c.acquire(ctx)
		if err != nil {
			wait := c.backoffWait(backoff)
			logger.WarnContext(
				ctx,
				"dhcp: acquire failed; will retry",
				"err",
				err,
				"backoff",
				wait.String(),
			)
			c.emit(leaseState(LeaseSelecting, time.Time{}, err))
			c.waitForAcquireRetry(ctx, wait)
			backoff = nextBackoff(backoff, c.cfg.MaxBackoff)

			continue
		}

		backoff = c.cfg.InitialBackoff

		c.bound(ctx, logger, lease)
	}
}

func (c *DHCPClient) linkReady() bool {
	link, err := c.lookupLink(c.cfg.Iface)

	return err == nil && link.Flags&net.FlagUp != 0 && link.Flags&net.FlagRunning != 0
}

func (c *DHCPClient) waitForAcquireRetry(ctx context.Context, wait time.Duration) {
	timer := c.newTimer(wait)
	defer timer.Stop()

	linkWasDown := !c.linkReady()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case <-c.linkChanged:
			linkWasDown = c.takeLinkDown() || linkWasDown
			if linkWasDown && c.linkReady() {
				return
			}
		}
	}
}

// recoverLease validates a saved address via INIT-REBOOT. When no server
// answers after INIT-REBOOT retransmissions and recovery DISCOVER, RFC 2131
// section 3.2 allows continuing to use the unexpired saved lease until expiry
// or a later renewal reply.
func (c *DHCPClient) recoverLease(ctx context.Context, cached LeaseInfo) *dhcpLease {
	if err := c.captureOrigin(); err != nil {
		c.mu.Lock()
		c.expiryPending = true
		c.mu.Unlock()
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, err))

		return nil
	}

	if cached.IP.To4() == nil || !time.Now().Before(cached.ExpiresAt) {
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, errSavedLeaseExpiredBeforeValidation))

		return nil
	}

	c.mu.Lock()
	matches := len(cached.LinkHardwareAddr) > 0 &&
		bytes.Equal(cached.LinkHardwareAddr, c.origin.LinkHardwareAddr)
	originMAC := append(net.HardwareAddr(nil), c.origin.LinkHardwareAddr...)
	c.mu.Unlock()

	if !matches {
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, errDHCPInterfaceChanged))

		return nil
	}

	backoff := c.cfg.InitialBackoff
	discoverAt := time.Now().Add(c.cfg.RestartWindow)
	attemptDeadline := earlier(discoverAt, cached.ExpiresAt)

	for time.Now().Before(attemptDeadline) && ctx.Err() == nil {
		attemptCtx, cancelAttempt := c.withDeadline(ctx, attemptDeadline)
		lease, err := c.restartAttempt(attemptCtx, cached)

		cancelAttempt()

		if err == nil {
			return lease
		}

		if errors.Is(err, errDHCPInterfaceChanged) {
			c.refreshExpiryOrigin(ctx)
			c.emit(leaseState(LeaseExpired, cached.AcquiredAt, err))

			return nil
		}

		if _, isNAK := errors.AsType[*nclient4.ErrNak](err); isNAK {
			c.emit(leaseState(LeaseExpired, cached.AcquiredAt, err))

			return nil
		}

		c.log.WarnContext(ctx, "dhcp: restart request failed", "err", err)
		c.emit(leaseState(LeaseRequesting, cached.AcquiredAt, err))

		wait := min(c.backoffWait(backoff), max(time.Until(attemptDeadline), 0))
		c.sleepOrCancel(ctx, wait)

		backoff = nextBackoff(backoff, c.cfg.MaxBackoff)
	}

	if ctx.Err() != nil {
		return nil
	}

	if time.Now().Before(cached.ExpiresAt) {
		acquired, finished := c.recoveryAcquire(ctx, cached)
		if finished {
			return acquired
		}

		if ctx.Err() == nil && time.Now().Before(cached.ExpiresAt) && c.originMatches() {
			fallback, err := cachedDHCPLease(cached, originMAC)
			if err == nil {
				c.log.InfoContext(
					ctx,
					"dhcp: server silent during restart; using unexpired saved lease",
					"ip",
					cached.IP.String(),
					"expires_at",
					cached.ExpiresAt,
				)

				return fallback
			}
		}
	}

	if ctx.Err() == nil {
		if !c.originMatches() {
			c.refreshExpiryOrigin(ctx)
		}

		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, errSavedLeaseExpired))
	}

	return nil
}

func (c *DHCPClient) recoveryAcquire(ctx context.Context, cached LeaseInfo) (*dhcpLease, bool) {
	c.mu.Lock()
	recoveryOrigin := c.origin
	c.mu.Unlock()

	acquireCtx, cancel := c.withDeadline(ctx, cached.ExpiresAt)
	defer cancel()

	acquired, err := c.acquire(acquireCtx)
	c.mu.Lock()
	sameLink := c.origin.LinkIndex == recoveryOrigin.LinkIndex &&
		bytes.Equal(c.origin.LinkHardwareAddr, recoveryOrigin.LinkHardwareAddr)
	c.mu.Unlock()

	if !sameLink || !c.originMatches() {
		c.refreshExpiryOrigin(ctx)
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, errDHCPInterfaceChanged))

		return nil, true
	}

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: recovery DISCOVER failed", "err", err)

		return nil, false
	}

	if !acquired.lease.ACK.YourIPAddr.Equal(cached.IP) {
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, errSavedAddressReplaced))
	}

	return acquired, true
}

func (c *DHCPClient) refreshExpiryOrigin(ctx context.Context) {
	err := c.captureOrigin()
	if err == nil {
		return
	}

	c.log.WarnContext(ctx, "dhcp: rejected lease link unavailable", "err", err)
	c.mu.Lock()
	c.expiryPending = true
	c.mu.Unlock()
}

func (c *DHCPClient) restartAttempt(ctx context.Context, cached LeaseInfo) (*dhcpLease, error) {
	client, err := c.openClient(
		nil,
		nclient4.WithTimeout(c.retransmitTimeout(c.cfg.RequestTimeout)),
		nclient4.WithRetry(-1),
		nclient4.WithLogger(newSlogDHCPLogger(c.log)),
	)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: restart socket open failed", "err", err)

		return nil, fmt.Errorf("open DHCP restart client: %w", err)
	}
	defer client.Close()

	if !c.originMatches() || !bytes.Equal(client.InterfaceAddr(), cached.LinkHardwareAddr) {
		return nil, errDHCPInterfaceChanged
	}

	request, err := c.restartRequest(client.InterfaceAddr(), cached.IP)
	if err != nil {
		return nil, fmt.Errorf("build DHCP restart request: %w", err)
	}

	deadline := earlier(time.Now().Add(c.cfg.RequestTimeout), cached.ExpiresAt)

	rctx, cancel := c.withDeadline(ctx, deadline)
	defer cancel()

	requestedAt := time.Now()
	response, err := client.SendAndRead(
		rctx,
		nclient4.DefaultServers,
		request,
		nclient4.IsMessageType(dhcpv4.MessageTypeAck, dhcpv4.MessageTypeNak),
	)

	if !c.originMatches() {
		return nil, errDHCPInterfaceChanged
	}

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: restart response read failed", "err", err)

		return nil, fmt.Errorf("DHCP restart request: %w", err)
	}

	if response.MessageType() == dhcpv4.MessageTypeNak {
		return nil, &nclient4.ErrNak{Nak: response}
	}

	lease := &nclient4.Lease{ACK: response, Offer: response, CreationTime: time.Now()}
	if err := validateLease(lease); err != nil {
		c.log.WarnContext(ctx, "dhcp: invalid restart ACK", "err", err)

		return nil, fmt.Errorf("invalid DHCP restart ACK: %w", err)
	}

	return &dhcpLease{lease: lease, requestedAt: requestedAt}, nil
}

func (c *DHCPClient) restartRequest(
	hardwareAddress net.HardwareAddr,
	requestedIP net.IP,
) (*dhcpv4.DHCPv4, error) {
	request, err := dhcpv4.New(
		dhcpv4.WithHwAddr(hardwareAddress),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithBroadcast(true),
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainName,
			dhcpv4.OptionDomainNameServer,
		),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(requestedIP.To4())),
	)
	if err != nil {
		c.log.Warn("dhcp: restart request encoding failed", "err", err)

		return nil, fmt.Errorf("new DHCP restart request: %w", err)
	}

	for _, modifier := range c.requestModifiers() {
		modifier(request)
	}

	return request, nil
}

// acquire performs full DORA. On success returns a Lease; on failure
// returns wrapped error.
func (c *DHCPClient) acquire(ctx context.Context) (*dhcpLease, error) {
	c.mu.Lock()
	c.origin = leaseState(LeaseInit, time.Time{}, nil)
	c.mu.Unlock()

	if err := c.captureOrigin(); err != nil {
		return nil, fmt.Errorf("DHCP interface: %w", err)
	}

	c.mu.Lock()
	expiryPending := c.expiryPending
	c.expiryPending = false
	c.mu.Unlock()

	if expiryPending {
		c.emit(leaseState(LeaseExpired, time.Time{}, errDHCPInterfaceChanged))
	}

	c.emit(leaseState(LeaseInit, time.Time{}, nil))

	client, err := c.openClient(
		nil,
		nclient4.WithTimeout(c.retransmitTimeout(c.cfg.DiscoverTimeout)),
		nclient4.WithRetry(-1),
		nclient4.WithLogger(newSlogDHCPLogger(c.log)),
	)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: nclient4.New failed", "err", err)

		return nil, fmt.Errorf("nclient4.New: %w", err)
	}
	defer client.Close()

	if !c.originMatches() || !bytes.Equal(client.InterfaceAddr(), c.origin.LinkHardwareAddr) {
		return nil, errDHCPInterfaceChangedSocketOpen
	}

	c.log.DebugContext(ctx, "dhcp: DISCOVER")
	c.emit(leaseState(LeaseSelecting, time.Time{}, nil))

	dctx, cancel := context.WithTimeout(ctx, c.cfg.DiscoverTimeout)
	offer, err := client.DiscoverOffer(dctx, c.requestModifiers()...)

	cancel()

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: DiscoverOffer failed", "err", err)

		return nil, fmt.Errorf("DiscoverOffer: %w", err)
	}

	c.log.DebugContext(
		ctx,
		"dhcp: OFFER received",
		"yiaddr",
		offer.YourIPAddr.String(),
		"siaddr",
		offer.ServerIdentifier(),
	)
	c.emit(leaseState(LeaseRequesting, time.Time{}, nil))

	rctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	requestedAt := time.Now()
	lease, err := client.RequestFromOffer(rctx, offer, c.requestModifiers()...)

	cancel()

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: RequestFromOffer failed", "err", err)

		return nil, fmt.Errorf("RequestFromOffer: %w", err)
	}

	if err := validateLease(lease); err != nil {
		return nil, fmt.Errorf("invalid DHCP ACK: %w", err)
	}

	if !c.originMatches() {
		return nil, errDHCPInterfaceChangedAcquire
	}

	c.log.DebugContext(
		ctx,
		"dhcp: ACK received",
		"yiaddr",
		lease.ACK.YourIPAddr.String(),
		"lease_time",
		lease.ACK.IPAddressLeaseTime(0).String(),
	)

	return &dhcpLease{lease: lease, requestedAt: requestedAt}, nil
}

func (c *DHCPClient) renewAttempt(
	ctx context.Context,
	lease *dhcpLease,
	current LeaseInfo,
	state LeaseState,
	now time.Time,
) (*dhcpLease, error) {
	options := []nclient4.ClientOpt{
		nclient4.WithTimeout(c.cfg.RenewTimeout),
		nclient4.WithRetry(1),
		nclient4.WithLogger(newSlogDHCPLogger(c.log)),
	}

	var unicast *LeaseInfo
	if state == LeaseRenewing {
		unicast = &current
	}

	client, err := c.openClient(unicast, options...)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: renewal socket open failed", "err", err)

		return nil, fmt.Errorf("open DHCP renewal client: %w", err)
	}
	defer client.Close()

	if !c.originMatches() || !bytes.Equal(client.InterfaceAddr(), current.LinkHardwareAddr) {
		return nil, errDHCPInterfaceChanged
	}

	deadline := earlier(now.Add(c.cfg.RenewTimeout), current.ExpiresAt)
	if state == LeaseRenewing {
		deadline = earlier(deadline, current.RebindAt)
	}

	rctx, cancel := c.withDeadline(ctx, deadline)
	defer cancel()

	var renewed *nclient4.Lease

	requestedAt := time.Now()
	if state == LeaseRebinding {
		renewed, err = c.rebind(rctx, client, lease.lease)
	} else {
		renewed, err = client.Renew(rctx, lease.lease, c.requestModifiers()...)
	}

	if !c.originMatches() {
		return nil, errDHCPInterfaceChanged
	}

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: renewal request failed", "err", err)

		return nil, fmt.Errorf("DHCP renewal request: %w", err)
	}

	return &dhcpLease{lease: renewed, requestedAt: requestedAt}, nil
}

func dhcpPacketClient(
	iface string,
) func(*LeaseInfo, ...nclient4.ClientOpt) (*nclient4.Client, error) {
	return func(unicast *LeaseInfo, options ...nclient4.ClientOpt) (
		*nclient4.Client,
		error,
	) {
		if unicast != nil {
			options = append(
				options,
				nclient4.WithUnicast(&net.UDPAddr{
					IP:   unicast.IP,
					Port: nclient4.ClientPort,
				}),
				nclient4.WithServerAddr(&net.UDPAddr{
					IP:   unicast.Server,
					Port: nclient4.ServerPort,
				}),
			)
		}

		return nclient4.New(iface, options...)
	}
}

func earlier(a, b time.Time) time.Time {
	if a.After(b) {
		return b
	}

	return a
}

func (c *DHCPClient) rebind(
	ctx context.Context,
	client *nclient4.Client,
	lease *nclient4.Lease,
) (*nclient4.Lease, error) {
	modifiers := append([]dhcpv4.Modifier{dhcpv4.WithBroadcast(true)}, c.requestModifiers()...)

	request, err := dhcpv4.NewRenewFromAck(lease.ACK, modifiers...)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: rebinding request build failed", "err", err)

		return nil, fmt.Errorf("build DHCP rebinding request: %w", err)
	}

	response, err := client.SendAndRead(
		ctx,
		nclient4.DefaultServers,
		request,
		nclient4.IsMessageType(dhcpv4.MessageTypeAck, dhcpv4.MessageTypeNak),
	)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: rebinding response read failed", "err", err)

		return nil, fmt.Errorf("read DHCP rebinding response: %w", err)
	}

	if response.MessageType() == dhcpv4.MessageTypeNak {
		return nil, &nclient4.ErrNak{Offer: lease.Offer, Nak: response}
	}

	return &nclient4.Lease{Offer: response, ACK: response, CreationTime: time.Now()}, nil
}

func (c *DHCPClient) requestModifiers() []dhcpv4.Modifier {
	modifiers := []dhcpv4.Modifier{requestClasslessRouteFirst}
	if len(c.cfg.ClientID) > 0 {
		modifiers = append(modifiers, dhcpv4.WithOption(dhcpv4.OptClientIdentifier(c.cfg.ClientID)))
	}

	return modifiers
}

func requestClasslessRouteFirst(packet *dhcpv4.DHCPv4) {
	requested := dhcpv4.OptionCodeList{dhcpv4.OptionClasslessStaticRoute}
	requested.Add(dhcpv4.OptionDomainNameServer)

	for _, code := range packet.ParameterRequestList() {
		requested.Add(code)
	}

	packet.UpdateOption(dhcpv4.OptParameterRequestList(requested...))
}

func nextBackoff(cur, maxB time.Duration) time.Duration {
	n := cur * dhcpBackoffMultiplier
	if n > maxB {
		return maxB
	}

	return n
}

type slogDHCPWriter struct{ base *slog.Logger }

// Write forwards raw log lines from nclient4 to slog at DEBUG level during
// DHCPv4 packet exchanges.
//
// Leading and trailing whitespace are trimmed before logging, and len(data)
// with a nil error is always returned to satisfy [io.Writer].
//
// Example:
//
//	Input:  nclient4 writes "sending DHCPDISCOVER\n"
//	Output: slog DEBUG record "dhcp: sending DHCPDISCOVER" emitted.
func (w slogDHCPWriter) Write(data []byte) (int, error) {
	w.base.Debug("dhcp: " + strings.TrimSpace(string(data)))

	return len(data), nil
}

type slogDHCPLogger struct {
	*log.Logger

	base *slog.Logger
}

func newSlogDHCPLogger(base *slog.Logger) slogDHCPLogger {
	return slogDHCPLogger{
		Logger: log.New(slogDHCPWriter{base: base}, "", 0),
		base:   base,
	}
}

// PrintMessage logs structured DHCPv4 packet metadata at DEBUG level to
// implement [nclient4.Logger] during lease exchanges.
//
// Records direction prefix, DHCP message type, yiaddr, and server identifier
// without mutating message.
//
// Example:
//
//	Input:  received DHCPACK offering 198.51.100.10 from 198.51.100.1
//	Output: slog DEBUG record with type="ACK" and yiaddr="198.51.100.10".
func (l slogDHCPLogger) PrintMessage(prefix string, message *dhcpv4.DHCPv4) {
	l.base.Debug(
		"dhcp: packet",
		"dir",
		prefix,
		"type",
		message.MessageType().String(),
		"yiaddr",
		message.YourIPAddr.String(),
		"server",
		message.ServerIdentifier(),
	)
}
