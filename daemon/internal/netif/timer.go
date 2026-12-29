package netif

// DHCPv4 client configuration normalization and timer helpers back
// StartDHCPClient using standard library timers and context deadlines.
//
// Example:
//
//	StartDHCPClient fills zero retry, discovery, request, renewal, and
//	restart window durations with package defaults before starting the
//	state machine goroutine.

import (
	"context"
	"crypto/rand"
	"math/big"
	"net"
	"slices"
	"time"
)

const (
	// RFC 2131 section 4.1 starts DHCPv4 retransmission backoff at 4 seconds,
	// doubles with +-1 second randomization, and caps at 64 seconds.
	defaultDHCPInitialBackoff    = 4 * time.Second
	defaultDHCPMaxBackoff        = 64 * time.Second
	dhcpBackoffJitter            = time.Second
	dhcpJitterSpanFactor         = 2
	defaultDHCPDiscoverTimeout   = 10 * time.Second
	defaultDHCPRetransmitTimeout = time.Second
	defaultDHCPRequestTimeout    = 10 * time.Second
	defaultDHCPRenewTimeout      = 10 * time.Second
)

func normalizeDHCPConfig(cfg DHCPConfig) DHCPConfig {
	if cfg.InitialBackoff == 0 {
		cfg.InitialBackoff = defaultDHCPInitialBackoff
	}

	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = defaultDHCPMaxBackoff
	}

	if cfg.DiscoverTimeout == 0 {
		cfg.DiscoverTimeout = defaultDHCPDiscoverTimeout
	}

	if cfg.RetransmitTimeout == 0 {
		cfg.RetransmitTimeout = defaultDHCPRetransmitTimeout
	}

	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = defaultDHCPRequestTimeout
	}

	if cfg.RenewTimeout == 0 {
		cfg.RenewTimeout = defaultDHCPRenewTimeout
	}

	if cfg.MinimumRenewalWait == 0 {
		cfg.MinimumRenewalWait = dhcpMinimumRetransmitWait
	}

	if cfg.RestartWindow == 0 {
		cfg.RestartWindow = defaultDHCPRestartWindow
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

func (c *DHCPClient) retransmitTimeout(attemptTimeout time.Duration) time.Duration {
	retransmit := c.cfg.RetransmitTimeout
	if retransmit <= 0 {
		retransmit = defaultDHCPRetransmitTimeout
	}

	if attemptTimeout > 0 && attemptTimeout < retransmit {
		return attemptTimeout
	}

	return retransmit
}

func (*DHCPClient) newTimer(delay time.Duration) *time.Timer {
	return time.NewTimer(delay)
}

func (c *DHCPClient) sleepOrCancel(ctx context.Context, delay time.Duration) {
	timer := c.newTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (*DHCPClient) withDeadline(
	parent context.Context,
	deadline time.Time,
) (context.Context, context.CancelFunc) {
	return context.WithDeadline(parent, deadline)
}

func (c *DHCPClient) backoffWait(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}

	limit := min(dhcpBackoffJitter, base)
	jitterFn := c.backoffJitter
	if jitterFn == nil {
		jitterFn = randomDHCPJitter
	}

	return max(base+jitterFn(limit), 0)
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
