package dhcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"goodkind.io/mwan/core/clock"
)

const (
	// DefaultDHCPInitialBackoff is the RFC 2131
	// section 4.1 initial retry backoff.
	DefaultDHCPInitialBackoff = 4 * time.Second
	// DefaultDHCPMaxBackoff caps RFC 2131 exponential
	// retry backoff.
	DefaultDHCPMaxBackoff = 64 * time.Second
	// DefaultDHCPDiscoverTimeout bounds one DORA
	// discovery wait.
	DefaultDHCPDiscoverTimeout = 10 * time.Second
	// DefaultDHCPRetransmitTimeout sets the resend
	// cadence inside an acquisition attempt.
	DefaultDHCPRetransmitTimeout = time.Second
	// DefaultDHCPRequestTimeout bounds one REQUEST
	// exchange.
	DefaultDHCPRequestTimeout = 10 * time.Second
	// DefaultDHCPRenewTimeout bounds one RENEW or
	// REBIND exchange.
	DefaultDHCPRenewTimeout = 10 * time.Second
	// DefaultDHCPRestartWindow sets how long
	// INIT-REBOOT runs before fallback DISCOVER.
	DefaultDHCPRestartWindow = time.Minute
	// DefaultDHCPMinimumRetransmitWait floors
	// renewal retry waits after silence.
	DefaultDHCPMinimumRetransmitWait = time.Minute

	dhcpBackoffJitter           = time.Second
	dhcpJitterSpanFactor        = 2
	dhcpBackoffMultiplier       = 2
	renewalWaitDivisor          = 2
	ipv4PrefixBits              = 32
	defaultRenewalNumerator     = 1
	defaultRenewalDenominator   = 2
	defaultRebindingNumerator   = 7
	defaultRebindingDenominator = 8
)

var (
	// ErrMissingDHCPACK reports an empty ACK message.
	ErrMissingDHCPACK = errors.New("missing DHCP ACK")
	// ErrInvalidAssignedAddress reports an invalid
	// IPv4 address in a DHCP ACK.
	ErrInvalidAssignedAddress = errors.New("invalid assigned address")
	// ErrMissingDHCPSubnetMask reports a missing
	// subnet mask option in a DHCP ACK.
	ErrMissingDHCPSubnetMask = errors.New("missing subnet mask")
	// ErrInvalidDHCPSubnetMask reports a non-IPv4
	// subnet mask option in a DHCP ACK.
	ErrInvalidDHCPSubnetMask = errors.New("invalid subnet mask")
	// ErrInvalidDHCPServer reports an invalid server
	// identifier in a DHCP ACK.
	ErrInvalidDHCPServer = errors.New("invalid server identifier")
	// ErrMissingDHCPLeaseTime reports a missing or
	// non-positive lease duration.
	ErrMissingDHCPLeaseTime = errors.New("missing or zero lease time")
	// ErrEmptyDHCPClasslessRoute reports an empty
	// RFC 3442 classless route option.
	ErrEmptyDHCPClasslessRoute = errors.New("empty classless route option")

	errSavedLeaseExpiredBeforeValidation = errors.New("saved DHCP lease expired before validation")
	errSavedLeaseExpired                 = errors.New("saved DHCP lease expired")
	errSavedAddressReplaced              = errors.New(
		"saved DHCP address replaced by a different address",
	)
	errDHCPInterfaceChanged           = errors.New("DHCP interface changed during exchange")
	errDHCPInterfaceChangedSocketOpen = errors.New("DHCP interface changed during socket open")
	errDHCPInterfaceChangedAcquire    = errors.New("DHCP interface changed during acquisition")
	errDHCPLeaseExpired               = errors.New("DHCP lease expired")
	errDHCPInterfaceChangedNow        = errors.New("DHCP interface changed")
	errDHCPRenewedLeaseExpired        = errors.New(
		"renewed DHCP lease expired before the ACK arrived",
	)
)

// Client4Deps supplies the external collaborators
// needed by Client4.
type Client4Deps struct {
	Config        Config
	Log           *slog.Logger
	Clock         clock.Clock
	Links         LinkOps
	Opener        DHCPv4Opener
	BackoffJitter func(time.Duration) time.Duration
}

// Client4 runs the RFC 2131 DHCPv4 client state
// machine over injected transport and clock ports.
type Client4 struct {
	cfg           Config
	log           *slog.Logger
	clk           clock.Clock
	links         LinkOps
	opener        DHCPv4Opener
	backoffJitter func(time.Duration) time.Duration

	mu            sync.Mutex
	last          LeaseInfo
	origin        LeaseInfo
	epoch         uint64
	expiryPending bool
	linkDownSeen  bool
	linkChanged   chan struct{}

	Events chan LeaseInfo
}

type dhcp4Lease struct {
	message     DHCPv4Message
	requestedAt time.Time
}

// NewClient4 constructs a Client4 with normalized
// configuration and defaults for optional ports.
//
// Callstack: start > addresses > [dhcp] > client4
//
// Called by:
//
//	Daemon startup wrappers and unit tests.
//
// Calls:
//   - NormalizeDHCPConfig (dhcpv4.go)
//
// What it does:
//  1. Fills unset timeout and backoff fields with
//     RFC 2131 defaults and clones mutable slices.
//  2. Defaults Clock to clock.NewReal() and
//     BackoffJitter to randomDHCPJitter when nil.
//
// Example:
//
//	Unit tests pass clock.NewFake and fake opener
//	implementations to run DORA without sockets.
func NewClient4(deps Client4Deps) *Client4 {
	cfg := NormalizeDHCPConfig(deps.Config)
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}

	clk := deps.Clock
	if clk == nil {
		clk = clock.NewReal()
	}

	jitter := deps.BackoffJitter
	if jitter == nil {
		jitter = randomDHCPJitter
	}

	return &Client4{
		cfg:           cfg,
		log:           log.With("component", "dhcp", "iface", cfg.Iface),
		clk:           clk,
		links:         deps.Links,
		opener:        deps.Opener,
		backoffJitter: jitter,
		mu:            sync.Mutex{},
		last:          leaseState(LeaseInit, time.Time{}, nil),
		origin:        leaseState(LeaseInit, time.Time{}, nil),
		epoch:         0,
		expiryPending: false,
		linkDownSeen:  false,
		linkChanged:   make(chan struct{}, 1),
		Events:        make(chan LeaseInfo, 1),
	}
}

// NormalizeDHCPConfig fills zero duration fields in
// cfg with RFC 2131 defaults and clones slices.
//
// Callstack: dhcp > [dhcpv4] > config
//
// Called by:
//
//	NewClient4 (dhcpv4.go)
//
// What it does:
//  1. Applies default backoff, discover, request,
//     renew, retransmit, and restart window values.
//  2. Deep-copies ClientID and CachedLease slices.
//
// Example:
//
//	An empty Config receives a 4s initial
//	backoff and a 64s maximum backoff.
func NormalizeDHCPConfig(cfg Config) Config {
	if cfg.InitialBackoff == 0 {
		cfg.InitialBackoff = DefaultDHCPInitialBackoff
	}

	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = DefaultDHCPMaxBackoff
	}

	if cfg.DiscoverTimeout == 0 {
		cfg.DiscoverTimeout = DefaultDHCPDiscoverTimeout
	}

	if cfg.RetransmitTimeout == 0 {
		cfg.RetransmitTimeout = DefaultDHCPRetransmitTimeout
	}

	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = DefaultDHCPRequestTimeout
	}

	if cfg.RenewTimeout == 0 {
		cfg.RenewTimeout = DefaultDHCPRenewTimeout
	}

	if cfg.MinimumRenewalWait == 0 {
		cfg.MinimumRenewalWait = DefaultDHCPMinimumRetransmitWait
	}

	if cfg.RestartWindow == 0 {
		cfg.RestartWindow = DefaultDHCPRestartWindow
	}

	cfg.ClientID = append([]byte(nil), cfg.ClientID...)
	if cfg.CachedLease != nil {
		cachedCopy := *cfg.CachedLease
		cachedCopy.LinkHardwareAddr = append(net.HardwareAddr(nil), cachedCopy.LinkHardwareAddr...)
		cachedCopy.IP = append(net.IP(nil), cachedCopy.IP...)
		cachedCopy.Gateway = append(net.IP(nil), cachedCopy.Gateway...)
		cachedCopy.Server = append(net.IP(nil), cachedCopy.Server...)
		cachedCopy.DNS = slices.Clone(cachedCopy.DNS)
		cachedCopy.Routes = make([]LeaseRoute, len(cfg.CachedLease.Routes))

		for i, route := range cfg.CachedLease.Routes {
			cachedCopy.Routes[i].Gateway = append(net.IP(nil), route.Gateway...)
			if route.Destination != nil {
				cachedCopy.Routes[i].Destination = &net.IPNet{
					IP:   append(net.IP(nil), route.Destination.IP...),
					Mask: append(net.IPMask(nil), route.Destination.Mask...),
				}
			}
		}

		cfg.CachedLease = &cachedCopy
	}

	return cfg
}

// LeaseMatchesLink checks that lease matches the
// current link index and hardware address of iface.
//
// Callstack: recovery > [dhcp] > link
//
// Called by:
//
//	Client4.originMatches (dhcpv4.go) and recovery
//	callers.
//
// What it does:
//  1. Calls links.LookupLink(iface).
//  2. Requires positive matching LinkIndex and equal
//     LinkHardwareAddr bytes.
//
// Example:
//
//	A saved lease for index 4 returns false if
//	enwan0 was recreated at index 9.
func LeaseMatchesLink(
	lease LeaseInfo,
	iface string,
	links LinkOps,
) (bool, error) {
	link, err := links.LookupLink(iface)
	if err != nil {
		slog.Warn("dhcp: find interface failed", "iface", iface, "err", err)

		return false, fmt.Errorf("find DHCP interface %s: %w", iface, err)
	}

	return lease.LinkIndex > 0 &&
		lease.LinkIndex == link.Index &&
		bytes.Equal(lease.LinkHardwareAddr, link.HardwareAddr), nil
}

// Start runs the DHCPv4 state machine in a
// background goroutine until ctx ends.
//
// Callstack: start > addresses > [dhcp] > client4
//
// Called by:
//
//	Daemon DHCPv4 integration entrypoints.
//
// Calls:
//   - Client4.Run (dhcpv4.go)
//
// What it does:
//  1. Spawns a goroutine running Run(ctx) with
//     panic recovery logged via c.log.
//
// Example:
//
//	Starting Client4 on enwan0 publishes the first
//	LeaseBound snapshot on Events after a valid ACK.
func (c *Client4) Start(ctx context.Context) {
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				c.log.ErrorContext(ctx, "dhcp: run panicked", "err", fmt.Sprint(recovered))
			}
		}()

		c.Run(ctx)
	}()
}

// Run executes lease recovery, DORA acquisition, and
// bound renewal loops until ctx cancels.
//
// Callstack: start > addresses > [dhcp] > loop
//
// Called by:
//
//	Client4.Start (dhcpv4.go) and unit tests.
//
// Calls:
//   - Client4.recoverLease (dhcpv4.go)
//   - Client4.acquire (dhcpv4.go)
//   - Client4.bound (dhcpv4.go)
//
// What it does:
//  1. Validates any CachedLease via INIT-REBOOT.
//  2. Repeats DORA acquisition with backoff and
//     enters bound renewal after each valid ACK.
//
// Example:
//
//	After acquiring 198.51.100.10/24 with a 1h
//	lease, Run emits LeaseBound and waits for T1.
func (c *Client4) Run(ctx context.Context) {
	backoff := c.cfg.InitialBackoff
	cached := c.cfg.CachedLease
	if cached != nil {
		if lease := c.recoverLease(ctx, *cached); lease != nil {
			c.bound(ctx, lease)
		}
	}

	for ctx.Err() == nil {
		select {
		case <-c.linkChanged:
		default:
		}

		c.takeLinkDown()

		lease, err := c.acquire(ctx)
		if err != nil {
			wait := c.backoffWait(backoff)
			c.log.WarnContext(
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
		c.bound(ctx, lease)
	}
}

// LastLease returns a cloned snapshot of the most
// recent LeaseInfo emitted by Client4.
//
// Callstack: status > [dhcp] > client4
//
// Called by:
//
//	Status handlers, health checks, and bound loop.
//
// What it does:
//  1. Copies hardware address and DNS slices under
//     c.mu so callers cannot mutate client state.
//
// Example:
//
//	Calling LastLease after ACK returns the bound
//	IPv4 address and DNS server list.
func (c *Client4) LastLease() LeaseInfo {
	c.mu.Lock()
	defer c.mu.Unlock()

	last := c.last
	last.LinkHardwareAddr = append(net.HardwareAddr(nil), last.LinkHardwareAddr...)
	last.DNS = slices.Clone(last.DNS)

	return last
}

// LinkChanged wakes Client4 when the interface
// reports a link-state transition.
//
// Callstack: netlink > [dhcp] > wake
//
// Called by:
//
//	Link monitor callbacks and VerifyLease.
//
// What it does:
//  1. Sends a non-blocking signal on linkChanged so
//     repeated transitions coalesce into one wakeup.
//
// Example:
//
//	When enwan0 regains carrier, Client4 wakes to
//	verify or reacquire its lease.
func (c *Client4) LinkChanged() {
	select {
	case c.linkChanged <- struct{}{}:
	default:
	}
}

// LinkDown records a carrier drop. The next
// LinkChanged call triggers lease verification.
//
// Callstack: netlink > [dhcp] > wake
//
// Called by:
//
//	Link monitor callbacks and VerifyLease.
//
// What it does:
//  1. Sets linkDownSeen under c.mu.
//
// Example:
//
//	Carrier loss latches linkDownSeen until the
//	link returns and wakes the bound loop.
func (c *Client4) LinkDown() {
	c.mu.Lock()
	c.linkDownSeen = true
	c.mu.Unlock()
}

// VerifyLease forces immediate INIT-REBOOT lease
// verification matching a link bounce.
//
// Callstack: reload > [dhcp] > verify
//
// Called by:
//
//	Reload and operator verification handlers.
//
// Calls:
//   - Client4.LinkDown (dhcpv4.go)
//   - Client4.LinkChanged (dhcpv4.go)
//
// What it does:
//  1. Latches linkDownSeen and wakes Client4.
//
// Example:
//
//	Reloading enwan0 triggers an immediate
//	DHCPREQUEST verification exchange.
func (c *Client4) VerifyLease() {
	c.LinkDown()
	c.LinkChanged()
}

// ValidateDHCPv4Message checks that a DHCPv4 ACK
// carries a usable IPv4 address, mask, server ID,
// positive lease time, and valid classless routes.
//
// Callstack: dhcp > [dhcpv4] > validate
//
// Called by:
//
//	Client4.acquire (dhcpv4.go)
//	Client4.restartAttempt (dhcpv4.go)
//	Client4.renewBoundLease (dhcpv4.go)
//
// What it does:
//  1. Rejects nil, unspecified, multicast, and
//     broadcast assigned addresses or server IDs.
//  2. Requires a 32-bit mask, positive lease time,
//     and valid classless route option when present.
//
// Example:
//
//	An ACK with lease time 0 fails with
//	ErrMissingDHCPLeaseTime.
func ValidateDHCPv4Message(msg DHCPv4Message) error {
	address := msg.YourIP.To4()
	if address == nil || address.IsUnspecified() || address.IsMulticast() ||
		address.Equal(net.IPv4bcast) {
		slog.Warn("dhcp: invalid assigned IPv4 address", "ip", msg.YourIP)

		return fmt.Errorf("%w: %v", ErrInvalidAssignedAddress, msg.YourIP)
	}

	if msg.SubnetMask == nil {
		return ErrMissingDHCPSubnetMask
	}

	if _, bits := msg.SubnetMask.Size(); bits != ipv4PrefixBits {
		return ErrInvalidDHCPSubnetMask
	}

	server := msg.Server.To4()
	if server == nil || server.IsUnspecified() || server.IsMulticast() ||
		server.Equal(net.IPv4bcast) {
		return fmt.Errorf("%w: %v", ErrInvalidDHCPServer, msg.Server)
	}

	if msg.LeaseTime <= 0 {
		return ErrMissingDHCPLeaseTime
	}

	if msg.HasClasslessRoute {
		if msg.ClasslessRouteErr != nil {
			return msg.ClasslessRouteErr
		}

		if len(msg.Routes) == 0 {
			return ErrEmptyDHCPClasslessRoute
		}
	}

	return nil
}

// DHCPv4MessageToLeaseInfo converts a validated
// DHCPv4 ACK into a LeaseInfo with T1, T2, and
// expiry timestamps anchored to requestedAt.
//
// Callstack: dhcp > [dhcpv4] > lease
//
// Called by:
//
//	Client4.bound (dhcpv4.go)
//	Client4.continueVerification (dhcpv4.go)
//	Client4.renewBoundLease (dhcpv4.go)
//
// What it does:
//  1. Prefers RFC 3442 classless static routes over
//     option 3 router when HasClasslessRoute is set.
//  2. Applies RFC 2131 defaults (T1 = 0.5x,
//     T2 = 0.875x) when server timers are unset or
//     inconsistent.
//
// Example:
//
//	A 1-hour lease with no T1/T2 sets RenewAt at
//	+30m, RebindAt at +52m30s, and ExpiresAt at +1h.
func DHCPv4MessageToLeaseInfo(
	state LeaseState,
	msg DHCPv4Message,
	acquired time.Time,
	requestedAt time.Time,
) LeaseInfo {
	info := leaseState(state, acquired, nil)
	info.IP = append(net.IP(nil), msg.YourIP...)
	if msg.SubnetMask != nil {
		info.PrefixLen, _ = msg.SubnetMask.Size()
	}

	if msg.HasClasslessRoute {
		info.Routes = cloneLeaseRoutes(msg.Routes)
		for _, route := range info.Routes {
			if route.Destination != nil {
				if ones, _ := route.Destination.Mask.Size(); ones == 0 {
					info.Gateway = append(net.IP(nil), route.Gateway...)

					break
				}
			}
		}
	} else if gateway := msg.Gateway.To4(); gateway != nil {
		info.Gateway = append(net.IP(nil), gateway...)
		info.Routes = []LeaseRoute{
			{
				Destination: &net.IPNet{
					IP:   net.IPv4zero,
					Mask: net.CIDRMask(0, ipv4PrefixBits),
				},
				Gateway: append(net.IP(nil), gateway...),
			},
		}
	}

	info.Server = append(net.IP(nil), msg.Server...)
	for _, server := range msg.DNS {
		address, ok := netip.AddrFromSlice(server.To4())
		if ok && !address.IsUnspecified() && !address.IsMulticast() &&
			address != netip.MustParseAddr("255.255.255.255") {
			info.DNS = append(info.DNS, address.Unmap())
		}
	}

	info.LeaseTime = msg.LeaseTime
	renewalTime := msg.RenewalTime
	rebindingTime := msg.RebindingTime
	if renewalTime <= 0 || renewalTime >= info.LeaseTime {
		renewalTime = info.LeaseTime * defaultRenewalNumerator / defaultRenewalDenominator
	}

	if rebindingTime <= renewalTime || rebindingTime >= info.LeaseTime {
		rebindingTime = info.LeaseTime * defaultRebindingNumerator / defaultRebindingDenominator
	}

	if renewalTime >= rebindingTime {
		renewalTime = info.LeaseTime * defaultRenewalNumerator / defaultRenewalDenominator
		rebindingTime = info.LeaseTime * defaultRebindingNumerator / defaultRebindingDenominator
	}

	info.RenewAt = requestedAt.Add(renewalTime)
	info.RebindAt = requestedAt.Add(rebindingTime)
	info.ExpiresAt = requestedAt.Add(info.LeaseTime)

	return info
}

// CachedDHCPv4Message reconstructs a DHCPv4Message
// from an unexpired saved LeaseInfo for fallback
// renewal after silent restarts.
//
// Callstack: recovery > [dhcpv4] > lease
//
// Called by:
//
//	Client4.recoverLease (dhcpv4.go)
//
// What it does:
//  1. Computes remaining lease time from
//     requestedAt to cached.ExpiresAt.
//  2. Copies routes, DNS, gateway, server, and
//     renewal timers into a DHCPv4Message.
//
// Example:
//
//	A saved lease with 30 minutes left rebuilds an
//	ACK message so T1/T2 renewals continue cleanly.
func CachedDHCPv4Message(
	cached LeaseInfo,
	hardwareAddress net.HardwareAddr,
	now time.Time,
) (DHCPv4Message, time.Time, error) {
	requestedAt := cached.AcquiredAt
	if requestedAt.IsZero() || !cached.ExpiresAt.After(requestedAt) {
		requestedAt = now
	}

	leaseTime := cached.ExpiresAt.Sub(requestedAt)
	if leaseTime <= 0 {
		return DHCPv4Message{}, time.Time{}, errSavedLeaseExpired
	}

	hwAddr := cached.LinkHardwareAddr
	if len(hwAddr) == 0 {
		hwAddr = hardwareAddress
	}

	msg := DHCPv4Message{
		Type:              DHCPv4MessageAck,
		HardwareAddr:      append(net.HardwareAddr(nil), hwAddr...),
		YourIP:            append(net.IP(nil), cached.IP.To4()...),
		SubnetMask:        nil,
		Gateway:           append(net.IP(nil), cached.Gateway.To4()...),
		Routes:            cloneLeaseRoutes(cached.Routes),
		HasClasslessRoute: len(cached.Routes) > 0,
		ClasslessRouteErr: nil,
		DNS:               nil,
		Server:            append(net.IP(nil), cached.Server.To4()...),
		LeaseTime:         leaseTime,
		RenewalTime:       0,
		RebindingTime:     0,
	}
	if cached.PrefixLen > 0 && cached.PrefixLen <= ipv4PrefixBits {
		msg.SubnetMask = net.CIDRMask(cached.PrefixLen, ipv4PrefixBits)
	}

	for _, server := range cached.DNS {
		if server.Is4() {
			msg.DNS = append(msg.DNS, net.IP(server.AsSlice()))
		}
	}

	if !cached.RenewAt.IsZero() && cached.RenewAt.After(requestedAt) &&
		cached.RenewAt.Before(cached.ExpiresAt) {
		msg.RenewalTime = cached.RenewAt.Sub(requestedAt)
	}

	if !cached.RebindAt.IsZero() && cached.RebindAt.After(requestedAt) &&
		cached.RebindAt.Before(cached.ExpiresAt) {
		msg.RebindingTime = cached.RebindAt.Sub(requestedAt)
	}

	return msg, requestedAt, nil
}

func (c *Client4) takeLinkDown() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	seen := c.linkDownSeen
	c.linkDownSeen = false

	return seen
}

func (c *Client4) emit(info LeaseInfo) {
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
	c.log.Debug("dhcp: state transition", "info", leaseInfoString(info))
}

func leaseInfoString(lease LeaseInfo) string {
	if lease.IP == nil {
		return fmt.Sprintf("state=%s err=%v", lease.State, lease.Err)
	}

	return fmt.Sprintf(
		"state=%s ip=%s/%d gw=%v server=%v lease=%s",
		lease.State,
		lease.IP,
		lease.PrefixLen,
		lease.Gateway,
		lease.Server,
		lease.LeaseTime,
	)
}

func (c *Client4) captureOrigin() error {
	link, err := c.links.LookupLink(c.cfg.Iface)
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

func (c *Client4) originMatches() bool {
	c.mu.Lock()
	origin := c.origin
	c.mu.Unlock()
	matches, err := LeaseMatchesLink(origin, c.cfg.Iface, c.links)

	return err == nil && matches
}

func (c *Client4) linkReady() bool {
	link, err := c.links.LookupLink(c.cfg.Iface)

	return err == nil && link.Up && link.Running
}

func (c *Client4) waitForAcquireRetry(ctx context.Context, wait time.Duration) {
	timer := c.clk.NewTimer(wait)
	defer timer.Stop()

	linkWasDown := !c.linkReady()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C():
			return
		case <-c.linkChanged:
			linkWasDown = c.takeLinkDown() || linkWasDown
			if linkWasDown && c.linkReady() {
				return
			}
		}
	}
}

func (c *Client4) recoverLease(ctx context.Context, cached LeaseInfo) *dhcp4Lease {
	if err := c.captureOrigin(); err != nil {
		c.mu.Lock()
		c.expiryPending = true
		c.mu.Unlock()
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, err))

		return nil
	}

	if cached.IP.To4() == nil || !c.clk.Now().Before(cached.ExpiresAt) {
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
	attemptDeadline := earlier(c.clk.Now().Add(c.cfg.RestartWindow), cached.ExpiresAt)

	for c.clk.Now().Before(attemptDeadline) && ctx.Err() == nil {
		attemptCtx, cancelAttempt := context.WithTimeout(
			ctx,
			max(attemptDeadline.Sub(c.clk.Now()), 0),
		)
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

		if _, isNAK := errors.AsType[*DHCPv4NakError](err); isNAK {
			c.emit(leaseState(LeaseExpired, cached.AcquiredAt, err))

			return nil
		}

		c.emit(leaseState(LeaseRequesting, cached.AcquiredAt, err))
		wait := min(c.backoffWait(backoff), max(attemptDeadline.Sub(c.clk.Now()), 0))
		waitDuration(ctx, c.clk, wait)
		backoff = nextBackoff(backoff, c.cfg.MaxBackoff)
	}

	if ctx.Err() != nil {
		return nil
	}

	if c.clk.Now().Before(cached.ExpiresAt) {
		acquired, finished := c.recoveryAcquire(ctx, cached)
		if finished {
			return acquired
		}

		if ctx.Err() == nil && c.clk.Now().Before(cached.ExpiresAt) && c.originMatches() {
			msg, requestedAt, err := CachedDHCPv4Message(cached, originMAC, c.clk.Now())
			if err == nil {
				return &dhcp4Lease{message: msg, requestedAt: requestedAt}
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

func (c *Client4) recoveryAcquire(ctx context.Context, cached LeaseInfo) (*dhcp4Lease, bool) {
	c.mu.Lock()
	recoveryOrigin := c.origin
	c.mu.Unlock()

	acquireCtx, cancel := context.WithTimeout(ctx, max(cached.ExpiresAt.Sub(c.clk.Now()), 0))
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
		return nil, false
	}

	if !acquired.message.YourIP.Equal(cached.IP) {
		c.emit(leaseState(LeaseExpired, cached.AcquiredAt, errSavedAddressReplaced))
	}

	return acquired, true
}

func (c *Client4) refreshExpiryOrigin(ctx context.Context) {
	err := c.captureOrigin()
	if err == nil {
		return
	}

	c.log.WarnContext(ctx, "dhcp: rejected lease link unavailable", "err", err)
	c.mu.Lock()
	c.expiryPending = true
	c.mu.Unlock()
}

func (c *Client4) restartAttempt(ctx context.Context, cached LeaseInfo) (*dhcp4Lease, error) {
	transport, err := c.opener(nil, c.retransmitTimeout(c.cfg.RequestTimeout), -1)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: open restart client failed", "err", err)

		return nil, fmt.Errorf("open DHCP restart client: %w", err)
	}
	defer transport.Close()

	if !c.originMatches() || !bytes.Equal(transport.InterfaceAddr(), cached.LinkHardwareAddr) {
		return nil, errDHCPInterfaceChanged
	}

	deadline := earlier(c.clk.Now().Add(c.cfg.RequestTimeout), cached.ExpiresAt)
	rctx, cancel := context.WithTimeout(ctx, max(deadline.Sub(c.clk.Now()), 0))
	defer cancel()

	requestedAt := c.clk.Now()
	response, err := transport.SendRestartRequest(rctx, cached.IP, c.cfg.ClientID)
	if !c.originMatches() {
		return nil, errDHCPInterfaceChanged
	}

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: restart request failed", "err", err)

		return nil, fmt.Errorf("DHCP restart request: %w", err)
	}

	if response.Type == DHCPv4MessageNak {
		return nil, &DHCPv4NakError{Server: response.Server, YourIP: response.YourIP}
	}

	if err := ValidateDHCPv4Message(response); err != nil {
		c.log.WarnContext(ctx, "dhcp: invalid restart ACK", "err", err)

		return nil, fmt.Errorf("invalid DHCP restart ACK: %w", err)
	}

	return &dhcp4Lease{message: response, requestedAt: requestedAt}, nil
}

func (c *Client4) acquire(ctx context.Context) (*dhcp4Lease, error) {
	c.mu.Lock()
	c.origin = leaseState(LeaseInit, time.Time{}, nil)
	c.mu.Unlock()

	if err := c.captureOrigin(); err != nil {
		c.log.WarnContext(ctx, "dhcp: capture interface origin failed", "err", err)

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
	transport, err := c.opener(nil, c.retransmitTimeout(c.cfg.DiscoverTimeout), -1)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: open client failed", "err", err)

		return nil, fmt.Errorf("open DHCP client: %w", err)
	}
	defer transport.Close()

	if !c.originMatches() || !bytes.Equal(transport.InterfaceAddr(), c.origin.LinkHardwareAddr) {
		return nil, errDHCPInterfaceChangedSocketOpen
	}

	c.emit(leaseState(LeaseSelecting, time.Time{}, nil))
	dctx, cancel := context.WithTimeout(ctx, c.cfg.DiscoverTimeout)
	offer, err := transport.DiscoverOffer(dctx, c.cfg.ClientID)
	cancel()
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: discover offer failed", "err", err)

		return nil, fmt.Errorf("DiscoverOffer: %w", err)
	}

	c.emit(leaseState(LeaseRequesting, time.Time{}, nil))
	rctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	requestedAt := c.clk.Now()
	ack, err := transport.RequestFromOffer(rctx, offer, c.cfg.ClientID)
	cancel()
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: request from offer failed", "err", err)

		return nil, fmt.Errorf("RequestFromOffer: %w", err)
	}

	if err := ValidateDHCPv4Message(ack); err != nil {
		return nil, fmt.Errorf("invalid DHCP ACK: %w", err)
	}

	if !c.originMatches() {
		return nil, errDHCPInterfaceChangedAcquire
	}

	return &dhcp4Lease{message: ack, requestedAt: requestedAt}, nil
}
