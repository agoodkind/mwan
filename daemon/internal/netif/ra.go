package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

// RAClient sends Router Solicitations and reads Router Advertisements on
// one interface, in-process via mdlayher/ndp. Replaces the prior shellout
// to /usr/bin/rdisc6.
//
// The connection joins the all-routers multicast group (ff02::2) on the
// interface's link-local source address at construction. Operations are
// bounded by per-call timeouts; the connection itself is long-lived and
// must be Close()d on shutdown.
//
// Capabilities required: CAP_NET_RAW (raw ICMPv6 socket).
type RAClient struct {
	iface *net.Interface
	conn  *ndp.Conn
	log   *slog.Logger
	clock clock
	mu    sync.Mutex // serialises SolicitRA so concurrent callers don't fight on the conn
}

// NewRAClient opens a raw ICMPv6 NDP socket on iface during IPv6 router
// discovery and DHCPv6 wake monitoring.
//
// It binds the interface's link-local address, enables hop-limit control
// metadata, and joins both ff02::2 (all-routers) and ff02::1 (all-nodes).
// Callers must call Close on shutdown; setup failures log a warning.
//
// Example:
//
//	Input:  WAN interface enatt0 with an active fe80::/64 link-local address
//	Output: RAClient joined to ff02::2 and ff02::1 ready for NDP traffic.
func NewRAClient(iface string, log *slog.Logger) (*RAClient, error) {
	log = log.With("component", "ra", "iface", iface)
	log.Debug("ra: NewRAClient entry")
	client, err := openRAClient(iface, log)
	if err != nil {
		log.Warn("ra: listener setup failed", "operation", "listen", "result", "failed", "err", err)
	}

	return client, err
}

func openRAClient(iface string, log *slog.Logger) (*RAClient, error) {
	netIface, err := net.InterfaceByName(iface)
	if err != nil {
		log.Warn("ra: interface lookup failed", "err", err)

		return nil, fmt.Errorf("InterfaceByName(%q): %w", iface, err)
	}

	log.Debug("ra: InterfaceByName ok", "index", netIface.Index, "mtu", netIface.MTU)

	// ndp.Listen takes the netip.Addr we want to bind as source. Pass the
	// link-local; the library will wait for one to appear if the iface is
	// brought up just before this call.
	conn, linkLocal, err := ndp.Listen(netIface, ndp.LinkLocal)
	if err != nil {
		log.Warn("ra: ndp listen failed", "err", err)

		return nil, fmt.Errorf("ndp.Listen(%q, link-local): %w", iface, err)
	}

	log.Debug("ra: ndp.Listen ok", "link_local", linkLocal.String())

	if err := conn.SetControlMessage(ipv6.FlagHopLimit, true); err != nil {
		_ = conn.Close()
		log.Warn("ra: hop limit control message failed", "err", err)

		return nil, fmt.Errorf("observe RA hop limit: %w", err)
	}

	// Join the all-routers multicast group so we receive RouterAdvertisements
	// even when they are sent unsolicited (router flooding the LAN).
	allRouters := netip.MustParseAddr("ff02::2")
	if err := conn.JoinGroup(allRouters); err != nil {
		_ = conn.Close()
		log.Warn("ra: join all-routers multicast failed", "err", err)

		return nil, fmt.Errorf("JoinGroup(ff02::2): %w", err)
	}

	log.Debug("ra: joined all-routers multicast group")

	if err := conn.JoinGroup(netip.MustParseAddr("ff02::1")); err != nil {
		_ = conn.Close()
		log.Warn("ra: join all-nodes multicast failed", "err", err)

		return nil, fmt.Errorf("JoinGroup(ff02::1): %w", err)
	}

	return &RAClient{
		iface: netIface,
		conn:  conn,
		log:   log,
		clock: realClock{},
		mu:    sync.Mutex{},
	}, nil
}

// SolicitRA sends one Router Solicitation and waits up to timeout for a
// Router Advertisement on the configured WAN interface.
//
// Concurrent callers serialize on RAClient.mu. On timeout it returns
// [context.DeadlineExceeded].
//
// Example:
//
//	Input:  link enatt0 regains carrier with a 4s solicitation timeout
//	Output: upstream RouterAdvertisement containing router lifetime and M/O.
func (c *RAClient) SolicitRA(
	ctx context.Context,
	timeout time.Duration,
) (*ndp.RouterAdvertisement, error) {
	advertisement, _, err := c.ReceiveRA(ctx, timeout, true)

	return advertisement, err
}

// ReceiveRA waits up to timeout for a valid link-local Router Advertisement
// with hop limit 255, optionally sending a Router Solicitation first.
//
// When solicit is true it multicasts a Router Solicitation to ff02::2 with
// the interface's source link-layer address. Returns the advertisement and
// zoneless router address, or [context.DeadlineExceeded] on timeout.
//
// Example:
//
//	Input:  passive watch (solicit=false) on enatt0 with 30s timeout
//	Output: RouterAdvertisement and fe80::1 router address from upstream.
func (c *RAClient) ReceiveRA(
	ctx context.Context,
	timeout time.Duration,
	solicit bool,
) (*ndp.RouterAdvertisement, netip.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	opLog := c.log.With("op", "SolicitRA", "timeout_ms", timeout.Milliseconds())
	opLog.DebugContext(ctx, "ra: SolicitRA entry")

	startTime := c.clock.Now()
	if err := c.prepareReceiveRA(ctx, opLog, startTime.Add(timeout), solicit); err != nil {
		return nil, netip.Addr{}, err
	}

	for {
		select {
		case <-ctx.Done():
			ctxErr := ctx.Err()

			return nil, netip.Addr{}, fmt.Errorf("ctx cancelled while waiting for RA: %w", ctxErr)
		default:
		}

		msg, control, from, err := c.conn.ReadFrom()
		dur := c.clock.Now().Sub(startTime)

		if err != nil {
			// Treat netConn timeout as DeadlineExceeded for the caller.
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				if solicit {
					c.log.WarnContext(
						ctx,
						"ra: deadline exceeded waiting for RA",
						"op",
						"SolicitRA",
						"timeout_ms",
						timeout.Milliseconds(),
						"waited_ms",
						dur.Milliseconds(),
					)
				}

				return nil, netip.Addr{}, context.DeadlineExceeded
			}

			return nil, netip.Addr{}, fmt.Errorf("read RA: %w", err)
		}

		opLog.DebugContext(
			ctx,
			"ra: ICMPv6 message received",
			"from",
			from.String(),
			"msg_type",
			fmt.Sprintf("%T", msg),
			"waited_ms",
			dur.Milliseconds(),
		)

		advertisement, ok := msg.(*ndp.RouterAdvertisement)
		if !ok || !from.IsLinkLocalUnicast() || control == nil || control.HopLimit != ndp.HopLimit {
			opLog.DebugContext(ctx, "ra: not a RA, continuing wait")

			continue
		}

		opLog.DebugContext(
			ctx,
			"ra: RouterAdvertisement received",
			"from",
			from.String(),
			"router_lifetime_s",
			advertisement.RouterLifetime.Seconds(),
			"managed_config",
			advertisement.ManagedConfiguration,
			"other_config",
			advertisement.OtherConfiguration,
		)

		return advertisement, from.WithZone(""), nil
	}
}

// Close releases the underlying raw ICMPv6 NDP socket during shutdown or
// interface teardown.
//
// Calling Close more than once is idempotent and returns nil after the
// socket has already been closed.
//
// Example:
//
//	Input:  DHCPv6 acquires a lease on enatt0 and stops the RA wake watcher
//	Output: raw ICMPv6 NDP socket closed and nil returned.
func (c *RAClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil {
		return nil
	}

	c.log.Debug("ra: Close entry")
	err := c.conn.Close()

	c.conn = nil
	if err != nil {
		c.log.Warn("ra: Close failed", "err", err)

		return fmt.Errorf("close RA client: %w", err)
	}

	return nil
}

func (c *RAClient) prepareReceiveRA(
	ctx context.Context,
	opLog *slog.Logger,
	deadline time.Time,
	solicit bool,
) error {
	if err := c.conn.SetReadDeadline(deadline); err != nil {
		opLog.WarnContext(ctx, "ra: set read deadline failed", "err", err)

		return fmt.Errorf("SetReadDeadline: %w", err)
	}

	if !solicit {
		return nil
	}

	solicitation := &ndp.RouterSolicitation{
		Options: []ndp.Option{
			&ndp.LinkLayerAddress{
				Direction: ndp.Source,
				Addr:      c.iface.HardwareAddr,
			},
		},
	}
	allRouters := netip.MustParseAddr("ff02::2")
	if err := c.conn.WriteTo(solicitation, nil, allRouters); err != nil {
		opLog.WarnContext(ctx, "ra: send router solicitation failed", "err", err)

		return fmt.Errorf("send RS: %w", err)
	}

	opLog.DebugContext(ctx, "ra: RouterSolicitation sent", "to", allRouters.String())

	return nil
}
