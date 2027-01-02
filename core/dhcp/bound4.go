package dhcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

type boundLease struct {
	lease            *dhcp4Lease
	current          LeaseInfo
	state            LeaseState
	noResponse       bool
	retainedDeadline time.Time
	verifyDiscoverAt time.Time
}

func (c *Client4) bound(ctx context.Context, lease *dhcp4Lease) {
	current := DHCPv4MessageToLeaseInfo(LeaseBound, lease.message, c.clk.Now(), lease.requestedAt)
	if !c.clk.Now().Before(current.ExpiresAt) {
		c.emit(leaseState(LeaseExpired, current.AcquiredAt, errDHCPLeaseExpired))

		return
	}

	c.emit(current)
	held := &boundLease{
		lease:            lease,
		current:          c.LastLease(),
		state:            LeaseBound,
		noResponse:       false,
		retainedDeadline: time.Time{},
		verifyDiscoverAt: time.Time{},
	}

	for {
		now := c.clk.Now()
		if !now.Before(held.current.ExpiresAt) {
			c.emit(leaseState(LeaseExpired, held.current.AcquiredAt, errDHCPLeaseExpired))

			return
		}

		deadline := held.retainedDeadline
		held.retainedDeadline = time.Time{}
		if deadline.IsZero() {
			deadline = c.renewalWaitDeadline(now, held.current, held.state, held.noResponse)
		}

		if !held.verifyDiscoverAt.IsZero() && ctx.Err() == nil && now.Before(deadline) {
			if c.continueVerification(ctx, held, deadline) {
				return
			}

			continue
		}

		wake := c.waitForRenewal(ctx, max(deadline.Sub(now), 0))
		if wake == renewalWakeCancelled {
			return
		}

		now = c.clk.Now()
		if !now.Before(held.current.ExpiresAt) {
			continue
		}

		if !c.originMatches() {
			c.refreshExpiryOrigin(ctx)
			c.emit(leaseState(LeaseExpired, held.current.AcquiredAt, errDHCPInterfaceChangedNow))

			return
		}

		if wake == renewalWakeReconnected {
			held.verifyDiscoverAt = now.Add(c.cfg.RestartWindow)
			held.retainedDeadline = deadline

			continue
		}

		if c.renewBoundLease(ctx, held, now) {
			return
		}
	}
}

func (c *Client4) continueVerification(
	ctx context.Context,
	held *boundLease,
	deadline time.Time,
) bool {
	verified, ended, discoverTried := c.verifyAfterReconnect(
		ctx,
		held.current,
		held.verifyDiscoverAt,
		deadline,
	)
	if ended {
		return true
	}

	if verified != nil {
		held.lease = verified
		c.emit(
			DHCPv4MessageToLeaseInfo(
				LeaseBound,
				verified.message,
				c.clk.Now(),
				verified.requestedAt,
			),
		)
		held.current = c.LastLease()
		held.state, held.noResponse = LeaseBound, false
		held.verifyDiscoverAt = time.Time{}

		return false
	}

	if discoverTried {
		active := held.current
		active.State = held.state
		active.Err = nil
		c.emit(active)
		if c.clk.Now().Before(deadline) {
			held.verifyDiscoverAt = time.Time{}
		}
	}

	held.retainedDeadline = deadline

	return false
}

func (c *Client4) renewBoundLease(
	ctx context.Context,
	held *boundLease,
	now time.Time,
) bool {
	if !now.Before(held.current.RebindAt) || held.current.Server.To4() == nil {
		held.state = LeaseRebinding
	} else {
		held.state = LeaseRenewing
	}

	active := held.current
	active.State = held.state
	active.Err = nil
	c.emit(active)
	newLease, err := c.renewAttempt(ctx, held.current, held.state, now)
	if errors.Is(err, errDHCPInterfaceChanged) {
		c.refreshExpiryOrigin(ctx)
		c.emit(leaseState(LeaseExpired, held.current.AcquiredAt, err))

		return true
	}

	if err != nil {
		if _, isNAK := errors.AsType[*DHCPv4NakError](err); isNAK {
			c.emit(leaseState(LeaseExpired, held.current.AcquiredAt, err))

			return true
		}

		active.Err = err
		c.emit(active)
		held.noResponse = errors.Is(err, ErrDHCPv4NoResponse) ||
			errors.Is(err, context.DeadlineExceeded)

		return false
	}

	held.noResponse = false
	if err := ValidateDHCPv4Message(newLease.message); err != nil {
		active.Err = err
		c.emit(active)

		return false
	}

	next := DHCPv4MessageToLeaseInfo(
		LeaseBound,
		newLease.message,
		c.clk.Now(),
		newLease.requestedAt,
	)
	if !c.clk.Now().Before(next.ExpiresAt) {
		c.emit(leaseState(LeaseExpired, held.current.AcquiredAt, errDHCPRenewedLeaseExpired))

		return true
	}

	held.lease = newLease
	c.emit(next)
	held.current = c.LastLease()
	held.state = LeaseBound
	held.verifyDiscoverAt = time.Time{}

	return false
}

func (c *Client4) renewAttempt(
	ctx context.Context,
	current LeaseInfo,
	state LeaseState,
	now time.Time,
) (*dhcp4Lease, error) {
	var unicast *LeaseInfo
	if state == LeaseRenewing {
		unicast = &current
	}

	transport, err := c.opener(unicast, c.cfg.RenewTimeout, 1)
	if err != nil {
		c.log.WarnContext(ctx, "dhcp: open renewal client failed", "err", err)

		return nil, fmt.Errorf("open DHCP renewal client: %w", err)
	}
	defer transport.Close()

	if !c.originMatches() || !bytes.Equal(transport.InterfaceAddr(), current.LinkHardwareAddr) {
		return nil, errDHCPInterfaceChanged
	}

	deadline := earlier(now.Add(c.cfg.RenewTimeout), current.ExpiresAt)
	if state == LeaseRenewing {
		deadline = earlier(deadline, current.RebindAt)
	}

	rctx, cancel := context.WithTimeout(ctx, max(deadline.Sub(c.clk.Now()), 0))
	defer cancel()

	requestedAt := c.clk.Now()
	var renewed DHCPv4Message
	if state == LeaseRebinding {
		renewed, err = transport.Rebind(rctx, current, c.cfg.ClientID)
	} else {
		renewed, err = transport.Renew(rctx, current, c.cfg.ClientID)
	}

	if !c.originMatches() {
		return nil, errDHCPInterfaceChanged
	}

	if err != nil {
		c.log.WarnContext(ctx, "dhcp: renewal request failed", "err", err)

		return nil, fmt.Errorf("DHCP renewal request: %w", err)
	}

	if renewed.Type == DHCPv4MessageNak {
		return nil, &DHCPv4NakError{Server: renewed.Server, YourIP: renewed.YourIP}
	}

	return &dhcp4Lease{message: renewed, requestedAt: requestedAt}, nil
}

func (c *Client4) verifyAfterReconnect(
	ctx context.Context,
	current LeaseInfo,
	discoverAt time.Time,
	limit time.Time,
) (*dhcp4Lease, bool, bool) {
	requestUntil := earlier(discoverAt, limit)
	backoff := c.cfg.InitialBackoff

	for c.clk.Now().Before(requestUntil) && ctx.Err() == nil {
		attemptCtx, cancelAttempt := context.WithTimeout(ctx, max(requestUntil.Sub(c.clk.Now()), 0))
		lease, err := c.restartAttempt(attemptCtx, current)
		cancelAttempt()
		if err == nil {
			return lease, false, false
		}

		if errors.Is(err, errDHCPInterfaceChanged) {
			c.refreshExpiryOrigin(ctx)
			c.emit(leaseState(LeaseExpired, current.AcquiredAt, err))

			return nil, true, false
		}

		if _, isNAK := errors.AsType[*DHCPv4NakError](err); isNAK {
			c.emit(leaseState(LeaseExpired, current.AcquiredAt, err))

			return nil, true, false
		}

		waitDuration(ctx, c.clk, min(c.backoffWait(backoff), max(requestUntil.Sub(c.clk.Now()), 0)))
		backoff = nextBackoff(backoff, c.cfg.MaxBackoff)
	}

	if ctx.Err() != nil || !c.clk.Now().Before(limit) {
		return nil, false, false
	}

	acquireCtx, cancelAcquire := context.WithTimeout(ctx, max(limit.Sub(c.clk.Now()), 0))
	defer cancelAcquire()
	acquired, finished := c.recoveryAcquire(acquireCtx, current)
	if acquired != nil {
		return acquired, false, true
	}

	return nil, finished, true
}

type renewalWake int

const (
	renewalWakeCancelled renewalWake = iota
	renewalWakeDeadline
	renewalWakeInterfaceChanged
	renewalWakeReconnected
)

func (c *Client4) waitForRenewal(ctx context.Context, wait time.Duration) renewalWake {
	timer := c.clk.NewTimer(wait)
	defer timer.Stop()
	linkWasDown := false

	for {
		select {
		case <-ctx.Done():
			return renewalWakeCancelled
		case <-c.linkChanged:
			if !c.originMatches() {
				return renewalWakeInterfaceChanged
			}

			linkWasDown = c.takeLinkDown() || linkWasDown
			if linkWasDown && c.linkReady() {
				return renewalWakeReconnected
			}
		case <-timer.C():
			if linkWasDown {
				c.LinkDown()
			}

			return renewalWakeDeadline
		}
	}
}

func (c *Client4) renewalWaitDeadline(
	now time.Time,
	current LeaseInfo,
	state LeaseState,
	noResponse bool,
) time.Time {
	deadline := current.RenewAt
	if state != LeaseBound {
		wait := c.cfg.RenewTimeout
		if noResponse {
			boundary := current.RebindAt
			if state == LeaseRebinding {
				boundary = current.ExpiresAt
			}

			wait = max(boundary.Sub(now)/renewalWaitDivisor, c.cfg.MinimumRenewalWait)
		}

		deadline = now.Add(wait)
	}

	deadline = earlier(deadline, current.ExpiresAt)
	if state != LeaseRebinding {
		deadline = earlier(deadline, current.RebindAt)
	}

	return deadline
}

func (c *Client4) retransmitTimeout(attemptTimeout time.Duration) time.Duration {
	retransmit := c.cfg.RetransmitTimeout
	if retransmit <= 0 {
		retransmit = DefaultDHCPRetransmitTimeout
	}

	if attemptTimeout > 0 && attemptTimeout < retransmit {
		return attemptTimeout
	}

	return retransmit
}

func (c *Client4) backoffWait(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}

	limit := min(dhcpBackoffJitter, base)

	return max(base+c.backoffJitter(limit), 0)
}

func leaseState(state LeaseState, acquired time.Time, err error) LeaseInfo {
	return LeaseInfo{
		State:             state,
		LinkIndex:         0,
		LinkHardwareAddr:  nil,
		InvalidationEpoch: 0,
		IP:                nil,
		PrefixLen:         0,
		Gateway:           nil,
		Routes:            nil,
		DNS:               nil,
		Server:            nil,
		LeaseTime:         0,
		AcquiredAt:        acquired,
		RenewAt:           time.Time{},
		RebindAt:          time.Time{},
		ExpiresAt:         time.Time{},
		Err:               err,
	}
}

func cloneLeaseRoutes(routes []LeaseRoute) []LeaseRoute {
	if len(routes) == 0 {
		return nil
	}

	cloned := make([]LeaseRoute, len(routes))
	for i, route := range routes {
		cloned[i].Gateway = append(net.IP(nil), route.Gateway...)
		if route.Destination != nil {
			cloned[i].Destination = &net.IPNet{
				IP:   append(net.IP(nil), route.Destination.IP...),
				Mask: append(net.IPMask(nil), route.Destination.Mask...),
			}
		}
	}

	return cloned
}

func nextBackoff(cur, maxB time.Duration) time.Duration {
	next := cur * dhcpBackoffMultiplier
	if next > maxB {
		return maxB
	}

	return next
}

func earlier(a, b time.Time) time.Time {
	if a.After(b) {
		return b
	}

	return a
}

func randomDHCPJitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}

	span := int64(limit)*dhcpJitterSpanFactor + 1
	offset, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return 0
	}

	return time.Duration(offset.Int64()) - limit
}
