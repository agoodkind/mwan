package dhcp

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
	coredhcp "goodkind.io/mwan/core/dhcp"
)

const (
	allRoutersMulticast = "ff02::2"
	allNodesMulticast   = "ff02::1"
)

// RAClient implements core/dhcp.NDPSocket using
// github.com/mdlayher/ndp over a raw ICMPv6 socket.
type RAClient struct {
	iface *net.Interface
	conn  *ndp.Conn
	log   *slog.Logger
	mu    sync.Mutex
}

// OpenRAClient opens a raw ICMPv6 NDP socket bound
// to the link-local address of iface and joins
// ff02::2 and ff02::1.
//
// Callstack: dhcpv6 > [backends/dhcp] > ndp
//
// Called by:
//
//	core/dhcp.OpenWithLinkLocalRetry callers.
//
// What it does:
//  1. Looks up iface via [net.InterfaceByName].
//  2. Binds ndp.Listen, enables hop-limit control
//     metadata, and joins all-routers and all-nodes
//     multicast groups.
//
// Example:
//
//	Opens an NDP listener on enwan0 ready to send
//	Router Solicitations and read Router
//	Advertisements.
func OpenRAClient(iface string, log *slog.Logger) (*RAClient, error) {
	if log == nil {
		log = slog.Default()
	}

	log = log.With("component", "ra", "iface", iface)
	log.Debug("ra: NewRAClient entry")
	netIface, err := net.InterfaceByName(iface)
	if err != nil {
		log.Warn("ra: interface lookup failed", "err", err)

		return nil, fmt.Errorf("InterfaceByName(%q): %w", iface, err)
	}

	conn, _, err := ndp.Listen(netIface, ndp.LinkLocal)
	if err != nil {
		log.Warn("ra: ndp listen failed", "err", err)

		return nil, fmt.Errorf("ndp.Listen(%q, link-local): %w", iface, err)
	}

	if err := conn.SetControlMessage(ipv6.FlagHopLimit, true); err != nil {
		_ = conn.Close()
		log.Warn("ra: set hop limit control message failed", "err", err)

		return nil, fmt.Errorf("observe RA hop limit: %w", err)
	}

	if err := conn.JoinGroup(netip.MustParseAddr(allRoutersMulticast)); err != nil {
		_ = conn.Close()
		log.Warn("ra: join all-routers group failed", "err", err)

		return nil, fmt.Errorf("JoinGroup(%s): %w", allRoutersMulticast, err)
	}

	if err := conn.JoinGroup(netip.MustParseAddr(allNodesMulticast)); err != nil {
		_ = conn.Close()
		log.Warn("ra: join all-nodes group failed", "err", err)

		return nil, fmt.Errorf("JoinGroup(%s): %w", allNodesMulticast, err)
	}

	return &RAClient{
		iface: netIface,
		conn:  conn,
		log:   log,
		mu:    sync.Mutex{},
	}, nil
}

// ReceiveRA waits up to timeout for a valid
// link-local Router Advertisement with hop limit
// 255, optionally sending a Router Solicitation.
//
// Callstack: dhcpv6 > [backends/dhcp] > ndp
//
// Called by:
//
//	core/dhcp.WaitDHCPv6RAWithSolicitor and RA wake
//	watchers.
//
// What it does:
//  1. Sets the read deadline and sends an RS to
//     ff02::2 when solicit is true.
//  2. Filters incoming ICMPv6 packets to valid
//     link-local RAs with hop limit 255.
//
// Example:
//
//	Returns ManagedConfiguration=true when an
//	upstream router requests stateful DHCPv6.
func (c *RAClient) ReceiveRA(
	ctx context.Context,
	timeout time.Duration,
	solicit bool,
) (coredhcp.RouterAdvertisement, error) {
	advertisement, from, err := c.ReceiveRawRA(ctx, timeout, solicit)
	if err != nil {
		return coredhcp.RouterAdvertisement{}, err
	}

	return coredhcp.RouterAdvertisement{
		From:                 from,
		HopLimit:             ndp.HopLimit,
		RouterLifetime:       advertisement.RouterLifetime,
		ManagedConfiguration: advertisement.ManagedConfiguration,
		OtherConfiguration:   advertisement.OtherConfiguration,
	}, nil
}

// ReceiveRawRA waits up to timeout for a valid link-local Router Advertisement
// with hop limit 255 and returns the decoded NDP message and source address.
//
// Callstack: resolver > [backends/dhcp] > ndp
//
// Called by:
//
//	RAClient.ReceiveRA and resolver RDNSS observers.
//
// What it does:
//  1. Sets the read deadline and sends an RS to ff02::2 when requested.
//  2. Filters ICMPv6 packets to link-local RAs with hop limit 255.
//
// Example:
//
//	Returns an NDP RouterAdvertisement with RDNSS options and router IP.
func (c *RAClient) ReceiveRawRA(
	ctx context.Context,
	timeout time.Duration,
	solicit bool,
) (*ndp.RouterAdvertisement, netip.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	opLog := c.log.With("op", "SolicitRA", "timeout_ms", timeout.Milliseconds())
	opLog.DebugContext(ctx, "ra: SolicitRA entry")

	startTime := time.Now()
	if err := c.prepareReceiveRA(ctx, opLog, startTime.Add(timeout), solicit); err != nil {
		return nil, netip.Addr{}, err
	}

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			c.log.WarnContext(ctx, "ra: context canceled while waiting for RA", "err", ctxErr)

			return nil, netip.Addr{}, fmt.Errorf("ctx canceled while waiting for RA: %w", ctxErr)
		}

		msg, control, from, err := c.conn.ReadFrom()
		dur := time.Since(startTime)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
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

			c.log.WarnContext(ctx, "ra: read router advertisement failed", "err", err)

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

// Close closes the underlying raw ICMPv6 socket.
//
// Callstack: dhcpv6 > [backends/dhcp] > ndp
//
// Called by:
//
//	RA readiness and wake watcher teardown.
//
// What it does:
//  1. Closes c.conn once under c.mu.
//
// Example:
//
//	Repeated Close calls return nil safely.
func (c *RAClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}

	err := c.conn.Close()
	c.conn = nil
	if err != nil {
		c.log.Warn("ra: close client failed", "err", err)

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
	if err := c.conn.WriteTo(
		solicitation,
		nil,
		netip.MustParseAddr(allRoutersMulticast),
	); err != nil {
		opLog.WarnContext(ctx, "ra: send router solicitation failed", "err", err)

		return fmt.Errorf("send RS: %w", err)
	}

	opLog.DebugContext(ctx, "ra: RouterSolicitation sent", "to", allRoutersMulticast)

	return nil
}
