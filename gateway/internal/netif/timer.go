package netif

// DHCPv4 lease timers and request deadlines use a clock seam on DHCPClient so
// production runs follow wall time while protocol tests drive T1, T2, and
// expiry transitions with a fake clock.
//
//	fake := clock.NewFake(time.Now().UTC())
//	client := netif.StartDHCPClientWithClock(ctx, log, cfg, fake)
//	fake.Advance(30 * time.Minute)
//	lease := <-client.Events
//	_ = lease.State

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	internalclock "goodkind.io/mwan/gateway/internal/clock"
)

const (
	defaultDHCPInitialBackoff  = 5 * time.Second
	defaultDHCPMaxBackoff      = 5 * time.Minute
	defaultDHCPDiscoverTimeout = 10 * time.Second
	defaultDHCPRequestTimeout  = 10 * time.Second
	defaultDHCPRenewTimeout    = 10 * time.Second
)

// StartDHCPClientWithClock starts a DHCPClient using clk for lease timestamps,
// renewal timers, and request deadlines.
//
// Production callers use StartDHCPClient with wall time, while protocol tests
// pass a Fake clock to drive T1, T2, and lease expiry without sleeping.
//
//	fake := clock.NewFake(time.Now().UTC())
//	client := netif.StartDHCPClientWithClock(ctx, log, cfg, fake)
//	fake.Advance(30 * time.Minute)
//	lease := <-client.Events
//	_ = lease.State
func StartDHCPClientWithClock(
	ctx context.Context,
	log *slog.Logger,
	cfg DHCPConfig,
	clk internalclock.Clock,
) *DHCPClient {
	cfg = normalizeDHCPConfig(cfg)

	client := &DHCPClient{
		cfg:           cfg,
		log:           log.With("component", "dhcp", "iface", cfg.Iface),
		clock:         clk,
		mu:            sync.Mutex{},
		last:          leaseState(LeaseInit, time.Time{}, nil),
		origin:        leaseState(LeaseInit, time.Time{}, nil),
		epoch:         0,
		expiryPending: false,
		linkDownSeen:  false,
		linkChanged:   make(chan struct{}, 1),
		lookupLink:    net.InterfaceByName,
		openClient:    dhcpPacketClient(cfg.Iface),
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

func (c *DHCPClient) newTimer(delay time.Duration) *internalclock.Timer {
	if timerClock, ok := c.clock.(internalclock.TimerClock); ok {
		return timerClock.NewTimer(delay)
	}

	return internalclock.NewWallTimer(delay)
}

func (c *DHCPClient) sleepOrCancel(ctx context.Context, delay time.Duration) {
	timer := c.newTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C():
	}
}

func (c *DHCPClient) withDeadline(
	parent context.Context,
	deadline time.Time,
) (context.Context, context.CancelFunc) {
	return internalclock.WithDeadline(parent, c.clock, deadline)
}
