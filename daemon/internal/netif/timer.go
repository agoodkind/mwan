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
	"net"
	"slices"
	"time"
)

const (
	defaultDHCPInitialBackoff  = 5 * time.Second
	defaultDHCPMaxBackoff      = 5 * time.Minute
	defaultDHCPDiscoverTimeout = 10 * time.Second
	defaultDHCPRequestTimeout  = 10 * time.Second
	defaultDHCPRenewTimeout    = 10 * time.Second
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
