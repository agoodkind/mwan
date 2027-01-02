package dhcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"
)

const (
	dhcpv6SolicitMaxDelay    = time.Second
	dhcpv6SolicitTimeout     = time.Second
	dhcpv6RequestTimeout     = time.Second
	dhcpv6RequestMaxRT       = 30 * time.Second
	dhcpv6RequestMaxCount    = 10
	dhcpv6ConfirmMaxDelay    = time.Second
	dhcpv6ConfirmTimeout     = time.Second
	dhcpv6ConfirmMaxRT       = 4 * time.Second
	dhcpv6ConfirmMaxDuration = 10 * time.Second
	dhcpv6RenewTimeout       = 10 * time.Second
	dhcpv6RenewMaxRT         = 600 * time.Second
	dhcpv6RebindTimeout      = 10 * time.Second
	dhcpv6RebindMaxRT        = 600 * time.Second
	dhcpv6DeclineTimeout     = time.Second
	dhcpv6MaxElapsedTime     = 0xffff * 10 * time.Millisecond
	dhcpv6TransportTimeout   = 48 * time.Hour
	dhcpv6RAWakeRead         = time.Second
)

var (
	errDHCPv6ExchangeTimeout     = errors.New("DHCPv6 exchange ended without a reply")
	errDHCPv6ExchangeInterrupted = errors.New("DHCPv6 exchange interrupted")
	errDHCPv6ExchangeAbandoned   = errors.New("DHCPv6 exchange ended after a lease change")
	errDHCPv6ExchangeWoken       = errors.New("DHCPv6 Solicit schedule restarted")
	errDHCPv6RestartRejected     = errors.New("DHCPv6 restart assignment rejected")
	errDHCPv6AdvertiseNoServerID = errors.New("advertise has no server ID")
	errDHCPv6ReceivePanic        = errors.New("DHCPv6 receive panicked")
	errDHCPv6LinksRequired       = errors.New("DHCPv6 link ops are required")
	errDHCPv6OpenerRequired      = errors.New("DHCPv6 transport opener is required")
)

type dhcpv6Retransmission struct {
	maxDelay time.Duration
	initial  time.Duration
	maximum  time.Duration
	count    int
	duration time.Duration
	end      time.Time
}

type dhcpv6ExchangeService struct {
	next     func() time.Time
	expire   func(ctx context.Context) bool
	declines <-chan netip.Addr
	decline  func(ctx context.Context, address netip.Addr) bool
	wake     <-chan struct{}
}

type dhcpv6TransmissionResult struct {
	response DHCPv6Message
	err      error
}

type dhcpv6RAWake struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type dhcpv6NegotiationState struct {
	transport        DHCPv6Transport
	link             LinkInfo
	lease            DHCPv6PDLease
	reacquireAddress bool
	backoff          time.Duration
	solicitMaxRT     time.Duration
	notifiedThrough  time.Time
}

// Start launches the DHCPv6-PD / IA_NA client loop
// in a background goroutine until ctx ends.
//
// Callstack: start > addresses > [dhcp] > client6
//
// Called by:
//
//	Daemon runtime StartDHCPv6 wiring and integration
//	tests.
//
// Calls:
//   - Client6.Run (session6.go)
//
// What it does:
//  1. Spawns Run inside a panic-recovering goroutine.
//
// Example:
//
//	Input:  live context and Client6 configured for enwan0
//	Output: background negotiation publishing on Events
func (client *Client6) Start(ctx context.Context) {
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				client.log.ErrorContext(ctx, "dhcpv6: client panicked", "err", recovered)
			}
		}()
		client.Run(ctx)
	}()
}

// Run executes the DHCPv6-PD / IA_NA lifecycle
// loop synchronously until ctx is canceled.
//
// Callstack: start > addresses > [dhcp] > client6
//
// Called by:
//
//	Client6.Start (session6.go) and unit tests.
//
// What it does:
//  1. Waits for link presence and optional RA flags.
//  2. Validates any cached lease via Confirm/Rebind.
//  3. Runs Solicit/Request/Renew/Rebind/Decline
//     until ctx ends, then closes Events.
//
// Example:
//
//	Input:  Client6 with fake transport and clock
//	Output: negotiated prefixes published on Events
func (client *Client6) Run(ctx context.Context) {
	defer close(client.Events)
	defer client.CompleteRecovery()

	if client.links == nil {
		client.log.WarnContext(ctx, "dhcpv6: link ops unavailable", "err", errDHCPv6LinksRequired)

		return
	}

	if client.opener == nil {
		client.log.WarnContext(ctx, "dhcpv6: opener unavailable", "err", errDHCPv6OpenerRequired)

		return
	}

	for ctx.Err() == nil {
		link, err := client.links.LookupLink(client.cfg.Iface)
		if err != nil {
			client.log.WarnContext(ctx, "dhcpv6: link unavailable", "err", err)
			if !client.waitOneSecond(ctx) {
				return
			}

			continue
		}

		if client.cfg.WaitForRA && !client.waitForRA(ctx, link.Index) {
			if !client.waitOneSecond(ctx) {
				return
			}

			continue
		}

		recovered, solicitMaxRT, err := client.recoverOnLink(ctx, link)
		if err != nil {
			client.log.WarnContext(ctx, "dhcpv6: recovery socket unavailable", "err", err)
			if !client.waitOneSecond(ctx) {
				return
			}

			continue
		}

		client.CompleteRecovery()

		transport, err := client.opener(client.cfg.Iface, dhcpv6TransportTimeout)
		if err != nil {
			client.log.WarnContext(ctx, "dhcpv6: socket unavailable", "err", err)
			if !client.waitOneSecond(ctx) {
				return
			}

			continue
		}

		client.negotiate(ctx, transport, link, recovered, solicitMaxRT)
		if err := transport.Close(); err != nil {
			client.log.WarnContext(ctx, "dhcpv6: close socket failed", "err", err)
		}
	}
}

func (client *Client6) waitForRA(ctx context.Context, linkIndex int) bool {
	if client.openRA == nil {
		return true
	}

	socket, err := OpenWithLinkLocalRetry(
		ctx,
		client.log,
		client.cfg.Iface,
		client.openRA,
		func(waitCtx context.Context, _ *slog.Logger, _ string, _ int) error {
			if !client.waitDuration(waitCtx, time.Second) {
				return waitCtx.Err()
			}

			return nil
		},
	)
	if err != nil {
		if ctx.Err() == nil {
			client.log.WarnContext(ctx, "dhcpv6: RA listener unavailable", "err", err)
		}

		return false
	}

	defer func() { _ = socket.Close() }()

	return WaitDHCPv6RAWithSolicitor(
		ctx,
		client.log,
		client.cfg.Iface,
		linkIndex,
		client.cfg.RequestAddress,
		socket,
		client.links,
		client.clk,
	)
}

func (client *Client6) recoverOnLink(
	ctx context.Context,
	link LinkInfo,
) (DHCPv6PDLease, time.Duration, error) {
	var empty DHCPv6PDLease
	solicitMaxRT := time.Hour
	if client.cfg.CachedLease == nil ||
		!CompatibleDHCPv6Lease(client.cfg, link, *client.cfg.CachedLease, client.clk.Now()) {
		return empty, solicitMaxRT, nil
	}

	transport, err := client.opener(client.cfg.Iface, dhcpv6TransportTimeout)
	if err != nil {
		client.log.WarnContext(ctx, "dhcpv6: open recovery socket failed", "err", err)

		return empty, solicitMaxRT, fmt.Errorf(
			"open DHCPv6 recovery socket on %s: %w",
			client.cfg.Iface,
			err,
		)
	}

	lease := client.recoverCached(ctx, transport, link, &solicitMaxRT)
	if err := transport.Close(); err != nil {
		client.log.WarnContext(ctx, "dhcpv6: close recovery socket failed", "err", err)
	}

	return lease, solicitMaxRT, nil
}

func (client *Client6) recoverCached(
	ctx context.Context,
	transport DHCPv6Transport,
	link LinkInfo,
	solicitMaxRT *time.Duration,
) DHCPv6PDLease {
	for ctx.Err() == nil {
		cached := ExpireDHCPv6Assignments(*client.cfg.CachedLease, client.clk.Now())
		if len(cached.Prefixes) == 0 && len(cached.Addresses) == 0 {
			break
		}

		lease, err := client.validateRestart(ctx, transport, link, cached, solicitMaxRT)
		if err == nil {
			client.Publish(lease)

			return lease
		}

		if errors.Is(err, errDHCPv6RestartRejected) || ctx.Err() != nil {
			break
		}

		if errors.Is(err, errDHCPv6ExchangeTimeout) {
			return client.retainUnexpired(ctx, link, cached)
		}

		client.log.WarnContext(ctx, "dhcpv6: restart validation pending", "err", err)
		if !client.waitOneSecond(ctx) {
			break
		}
	}

	var empty DHCPv6PDLease

	return empty
}

func (client *Client6) retainUnexpired(
	ctx context.Context,
	link LinkInfo,
	cached DHCPv6PDLease,
) DHCPv6PDLease {
	unexpired := ExpireDHCPv6Assignments(cached, client.clk.Now())
	if len(unexpired.Prefixes) == 0 && len(unexpired.Addresses) == 0 {
		var empty DHCPv6PDLease

		return empty
	}

	unexpired.LinkIndex = link.Index
	client.log.InfoContext(
		ctx,
		"dhcpv6: server silent during restart; using unexpired saved lease",
		"prefixes",
		len(unexpired.Prefixes),
		"addresses",
		len(unexpired.Addresses),
	)
	client.Publish(unexpired)

	return unexpired
}

func (client *Client6) validateRestart(
	ctx context.Context,
	transport DHCPv6Transport,
	link LinkInfo,
	cached DHCPv6PDLease,
	solicitMaxRT *time.Duration,
) (DHCPv6PDLease, error) {
	cached = ExpireDHCPv6Assignments(cached, client.clk.Now())
	if len(cached.Prefixes) == 0 && len(cached.Addresses) == 0 {
		return DHCPv6PDLease{}, errDHCPv6RestartRejected
	}

	if len(cached.Prefixes) == 0 {
		confirm := client.cfg
		confirm.RequestPrefix = false
		reply, err := client.exchangeRestart(
			ctx,
			transport,
			confirm,
			DHCPv6MessageConfirm,
			cached,
			solicitMaxRT,
		)
		if err != nil {
			return DHCPv6PDLease{}, err
		}

		if !reply.HasStatus || reply.StatusCode != DHCPv6StatusSuccess {
			return DHCPv6PDLease{}, errDHCPv6RestartRejected
		}

		cached = ExpireDHCPv6Assignments(cached, client.clk.Now())
		if len(cached.Addresses) == 0 {
			return DHCPv6PDLease{}, errDHCPv6RestartRejected
		}

		cached.ServerID = bytes.Clone(reply.ServerID)
		cached.LinkIndex = link.Index

		return cached, nil
	}

	reply, err := client.exchangeRestart(
		ctx,
		transport,
		client.cfg,
		DHCPv6MessageRebind,
		cached,
		solicitMaxRT,
	)
	if err != nil {
		return DHCPv6PDLease{}, err
	}

	validated, err := ParseDHCPv6Reply(reply, client.cfg, nil, link, nil, client.clk.Now())
	if err != nil {
		return DHCPv6PDLease{}, errDHCPv6RestartRejected
	}

	return validated, nil
}

func (client *Client6) exchangeRestart(
	ctx context.Context,
	transport DHCPv6Transport,
	config DHCPv6PDConfig,
	messageType DHCPv6MessageType,
	cached DHCPv6PDLease,
	solicitMaxRT *time.Duration,
) (DHCPv6Message, error) {
	timing := dhcpv6Retransmission{
		maxDelay: dhcpv6ConfirmMaxDelay,
		initial:  dhcpv6ConfirmTimeout,
		maximum:  dhcpv6ConfirmMaxRT,
		count:    0,
		duration: dhcpv6ConfirmMaxDuration,
		end:      LatestDHCPv6Validity(cached),
	}
	prepare := func(message *DHCPv6Message) error {
		current := ExpireDHCPv6Assignments(cached, client.clk.Now())
		if len(current.Prefixes) == 0 && len(current.Addresses) == 0 {
			return errDHCPv6RestartRejected
		}

		if messageType == DHCPv6MessageRebind && len(current.Prefixes) == 0 {
			return context.DeadlineExceeded
		}

		requestConfig := config
		requestConfig.RequestPrefix = len(current.Prefixes) != 0
		requestConfig.RequestAddress = len(current.Addresses) != 0
		client.configureMessage(message, requestConfig, messageType, &current)

		return nil
	}
	match := MatchDHCPv6Response(config, DHCPv6MessageReply, nil)
	response, err := client.exchangeRetransmitting(
		ctx,
		transport,
		config,
		messageType,
		timing,
		prepare,
		match,
		nil,
		nil,
	)
	if err != nil {
		return DHCPv6Message{}, err
	}

	UpdateDHCPv6SolMaxRT(response, solicitMaxRT)

	return response, nil
}

func (client *Client6) negotiate(
	ctx context.Context,
	transport DHCPv6Transport,
	link LinkInfo,
	lease DHCPv6PDLease,
	solicitMaxRT time.Duration,
) {
	state := &dhcpv6NegotiationState{
		transport:        transport,
		link:             link,
		lease:            lease,
		reacquireAddress: false,
		backoff:          time.Second,
		solicitMaxRT:     solicitMaxRT,
		notifiedThrough:  time.Time{},
	}
	if len(state.lease.Prefixes) != 0 || len(state.lease.Addresses) != 0 {
		state.notifiedThrough = client.clk.Now()
		client.completeRecovered(ctx, state)
	}

	var raWake *dhcpv6RAWake
	defer func() { raWake.stop() }()

	for ctx.Err() == nil {
		raWake = client.updateRAWake(ctx, state.lease, raWake)
		if !client.stepNegotiation(ctx, state) {
			return
		}
	}
}

func (client *Client6) completeRecovered(ctx context.Context, state *dhcpv6NegotiationState) {
	for ctx.Err() == nil &&
		(client.cfg.RequestPrefix && len(state.lease.Prefixes) == 0 ||
			client.cfg.RequestAddress && len(state.lease.Addresses) == 0) {
		if !client.acquireMissing(ctx, state) {
			return
		}
	}
}

func (client *Client6) acquireMissing(ctx context.Context, state *dhcpv6NegotiationState) bool {
	expired := ExpireDHCPv6Assignments(state.lease, client.clk.Now())
	if len(expired.Prefixes) != len(state.lease.Prefixes) ||
		len(expired.Addresses) != len(state.lease.Addresses) {
		state.lease = expired
		client.Publish(state.lease)
	}

	if len(state.lease.Prefixes) == 0 && len(state.lease.Addresses) == 0 {
		return false
	}

	missing := client.cfg
	missing.RequestPrefix = client.cfg.RequestPrefix && len(state.lease.Prefixes) == 0
	missing.RequestAddress = client.cfg.RequestAddress && len(state.lease.Addresses) == 0
	if !missing.RequestPrefix && !missing.RequestAddress {
		return false
	}

	acquireCtx, cancel := context.WithDeadline(ctx, LatestDHCPv6Validity(state.lease))
	defer cancel()

	end := NextDHCPv6Deadline(state.lease, client.clk.Now())
	replacement, err := client.acquire(
		acquireCtx,
		state.transport,
		missing,
		state.link,
		&state.solicitMaxRT,
		nil,
		end,
		0,
		nil,
	)
	expired = ExpireDHCPv6Assignments(state.lease, client.clk.Now())
	changed := len(expired.Prefixes) != len(state.lease.Prefixes) ||
		len(expired.Addresses) != len(state.lease.Addresses)
	state.lease = expired
	if err != nil {
		if changed {
			client.Publish(state.lease)
		}

		if len(state.lease.Prefixes) == 0 && len(state.lease.Addresses) == 0 {
			return false
		}

		client.log.WarnContext(ctx, "dhcpv6: missing association acquisition failed", "err", err)
	} else {
		MergeMissingDHCPv6(&state.lease, replacement, missing)
		client.Publish(state.lease)
	}

	if !client.waitOneSecond(ctx) {
		return false
	}

	return client.cfg.RequestPrefix && len(state.lease.Prefixes) == 0 ||
		client.cfg.RequestAddress && len(state.lease.Addresses) == 0
}

func (client *Client6) stepNegotiation(ctx context.Context, state *dhcpv6NegotiationState) bool {
	if state.reacquireAddress && len(state.lease.Prefixes) != 0 &&
		client.servicePrefixWhileAcquiringAddress(ctx, state) {
		return true
	}

	if len(state.lease.Prefixes) == 0 && len(state.lease.Addresses) == 0 ||
		state.reacquireAddress {
		return client.acquireInNegotiation(ctx, state)
	}

	now := client.clk.Now()
	validUntil := LatestDHCPv6Validity(state.lease)
	if client.handleExpired(now, validUntil, state) {
		return true
	}

	renewAt, rebindAt := DHCPv6AssociationTimers(state.lease)
	if now.Before(renewAt) {
		deadline := NextDHCPv6Deadline(state.lease, state.notifiedThrough)
		wait := dhcpv6WaitDuration(min(renewAt.Sub(now), validUntil.Sub(now)), now, deadline)
		address, ok, _ := client.waitOrDecline(ctx, wait, nil)
		if !ok {
			return false
		}

		client.processDecline(ctx, state, address)

		return true
	}

	return client.renewInNegotiation(ctx, state, !now.Before(rebindAt), rebindAt)
}

func (client *Client6) handleExpired(
	now time.Time,
	validUntil time.Time,
	state *dhcpv6NegotiationState,
) bool {
	deadline := NextDHCPv6Deadline(state.lease, state.notifiedThrough)
	if !deadline.IsZero() && !now.Before(deadline) {
		state.lease = ExpireDHCPv6Assignments(state.lease, now)
		client.Publish(state.lease)
		state.notifiedThrough = deadline
		if len(state.lease.Prefixes) == 0 && len(state.lease.Addresses) == 0 {
			state.backoff = time.Second
		}

		return true
	}

	if !now.Before(validUntil) {
		var empty DHCPv6PDLease
		state.lease = empty
		state.backoff = time.Second
		client.Publish(state.lease)

		return true
	}

	return false
}

func (client *Client6) renewInNegotiation(
	ctx context.Context,
	state *dhcpv6NegotiationState,
	rebinding bool,
	rebindAt time.Time,
) bool {
	service := client.renewalService(state)
	replacement, err := client.renew(ctx, state, rebinding, rebindAt, service)
	if err == nil {
		state.lease = replacement
		client.Publish(state.lease)
		state.notifiedThrough = state.lease.AcquiredAt
		state.backoff = time.Second

		return true
	}

	if noBinding, ok := errors.AsType[*DHCPv6NoBindingError](err); ok {
		return client.requestAfterNoBinding(ctx, state, noBinding.ServerID)
	}

	client.log.WarnContext(ctx, "dhcpv6: renewal failed", "rebinding", rebinding, "err", err)
	if errors.Is(err, errDHCPv6ExchangeTimeout) || errors.Is(err, errDHCPv6ExchangeAbandoned) {
		if len(state.lease.Prefixes) == 0 && len(state.lease.Addresses) == 0 {
			state.backoff = time.Second
		}

		return true
	}

	return client.waitRenewBackoff(ctx, state, rebinding)
}

func (client *Client6) waitRenewBackoff(
	ctx context.Context,
	state *dhcpv6NegotiationState,
	rebinding bool,
) bool {
	_, rebindAt := DHCPv6AssociationTimers(state.lease)
	retryDeadline := rebindAt
	if rebinding {
		retryDeadline = LatestDHCPv6Validity(state.lease)
	}

	now := client.clk.Now()
	deadline := NextDHCPv6Deadline(state.lease, state.notifiedThrough)
	wait := dhcpv6WaitDuration(
		min(JitterDHCPv6(state.backoff), retryDeadline.Sub(now)),
		now,
		deadline,
	)
	address, ok, _ := client.waitOrDecline(ctx, wait, nil)
	if !ok {
		return false
	}

	client.processDecline(ctx, state, address)
	state.backoff = min(state.backoff*dhcpv6BackoffFactor, dhcpv6MaxRenewBackoff)

	return true
}

func (client *Client6) requestAfterNoBinding(
	ctx context.Context,
	state *dhcpv6NegotiationState,
	serverID []byte,
) bool {
	if len(serverID) == 0 {
		serverID = state.lease.ServerID
	}

	if len(serverID) == 0 {
		var empty DHCPv6PDLease
		state.lease = empty
		state.backoff = time.Second
		client.Publish(state.lease)

		return true
	}

	client.log.InfoContext(ctx, "dhcpv6: server returned NoBinding; sending Request")
	replacement, err := client.requestFromServer(
		ctx,
		state.transport,
		client.cfg,
		serverID,
		state.link,
		&state.solicitMaxRT,
		&state.lease,
		nil,
		LatestDHCPv6Validity(state.lease),
	)
	if err == nil {
		state.lease = replacement
		state.reacquireAddress = client.cfg.RequestAddress && len(state.lease.Addresses) == 0
		client.Publish(state.lease)
		state.notifiedThrough = state.lease.AcquiredAt
		state.backoff = time.Second

		return true
	}

	client.log.WarnContext(ctx, "dhcpv6: Request after NoBinding failed", "err", err)
	state.backoff = min(state.backoff*dhcpv6BackoffFactor, dhcpv6MaxRenewBackoff)

	return ctx.Err() == nil
}

func (client *Client6) acquireInNegotiation(
	ctx context.Context,
	state *dhcpv6NegotiationState,
) bool {
	var previous *DHCPv6PDLease
	if state.reacquireAddress {
		previous = &state.lease
	}

	var end time.Time
	solicitCount := 0
	if len(state.lease.Prefixes) != 0 {
		now := client.clk.Now()
		end = LatestDHCPv6Validity(state.lease)
		if state.lease.RenewAt.After(now) {
			end = earliestDHCPv6Time(end, state.lease.RenewAt)
		} else {
			solicitCount = 1
		}
	}

	wake := client.solicitWake(state.lease)
	replacement, err := client.acquire(
		ctx,
		state.transport,
		client.cfg,
		state.link,
		&state.solicitMaxRT,
		previous,
		end,
		solicitCount,
		wake,
	)
	if errors.Is(err, errDHCPv6ExchangeWoken) {
		client.log.InfoContext(ctx, "dhcpv6: Solicit schedule restarted")
		state.backoff = time.Second

		return true
	}

	if err != nil {
		client.log.WarnContext(ctx, "dhcpv6: acquisition failed", "err", err)
	} else {
		state.lease = replacement
		state.reacquireAddress = client.cfg.RequestAddress && len(state.lease.Addresses) == 0
		client.Publish(state.lease)
		state.notifiedThrough = state.lease.AcquiredAt
		if !state.reacquireAddress {
			state.backoff = time.Second

			return true
		}
	}

	return client.waitAcquireBackoff(ctx, state, wake)
}

func (client *Client6) waitAcquireBackoff(
	ctx context.Context,
	state *dhcpv6NegotiationState,
	wake <-chan struct{},
) bool {
	wait := min(JitterDHCPv6(state.backoff), state.solicitMaxRT)
	if len(state.lease.Prefixes) != 0 {
		now := client.clk.Now()
		wait = min(wait, LatestDHCPv6Validity(state.lease).Sub(now))
		if state.lease.RenewAt.After(now) {
			wait = min(wait, state.lease.RenewAt.Sub(now))
		}
	}

	address, ok, woken := client.waitOrDecline(ctx, wait, wake)
	if !ok {
		return false
	}

	if woken {
		client.log.InfoContext(ctx, "dhcpv6: Solicit schedule restarted")
		state.backoff = time.Second

		return true
	}

	client.processDecline(ctx, state, address)
	state.backoff = min(state.backoff*dhcpv6BackoffFactor, state.solicitMaxRT)

	return true
}

func (client *Client6) servicePrefixWhileAcquiringAddress(
	ctx context.Context,
	state *dhcpv6NegotiationState,
) bool {
	now := client.clk.Now()
	state.lease = ExpireDHCPv6Assignments(state.lease, now)
	if len(state.lease.Prefixes) == 0 {
		client.Publish(state.lease)

		return false
	}

	if now.Before(state.lease.RenewAt) {
		return false
	}

	rebinding := !now.Before(state.lease.RebindAt)
	service := client.renewalService(state)
	replacement, err := client.renew(ctx, state, rebinding, state.lease.RebindAt, service)
	if err != nil {
		client.log.WarnContext(
			ctx,
			"dhcpv6: prefix renewal during address acquisition failed",
			"err",
			err,
		)

		return false
	}

	state.lease = replacement
	client.Publish(state.lease)
	state.notifiedThrough = state.lease.AcquiredAt
	state.reacquireAddress = client.cfg.RequestAddress && len(state.lease.Addresses) == 0

	return true
}
