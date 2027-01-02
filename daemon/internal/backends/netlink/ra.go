package netlink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/mdlayher/ndp"
	"goodkind.io/mwan/core/kernel/resolver"
)

// RawRAClient reads raw NDP Router Advertisements from an interface.
// Callers inject a concrete implementation (such as backends/dhcp.OpenRAClient)
// so backends/netlink does not import backends/dhcp.
type RawRAClient interface {
	ReceiveRawRA(
		ctx context.Context,
		timeout time.Duration,
		solicit bool,
	) (*ndp.RouterAdvertisement, netip.Addr, error)
	Close() error
}

// RawRAOpener opens a RawRAClient bound to iface.
type RawRAOpener func(iface string, log *slog.Logger) (RawRAClient, error)

var errRAOpenerRequired = errors.New("netlink RA opener is required")

type raClientAdapter struct {
	inner RawRAClient
}

// NewRAOpener returns a Router Advertisement RDNSS client opener for resolver.
//
// Callstack: start > runtime > [netlink] > ndp
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Returns a function that opens an NDP RA observer on iface using
//     the injected RawRAOpener.
//
// Example:
//
//	"enwan0" -> resolver.RAClient reading RDNSS options
func NewRAOpener(
	open RawRAOpener,
) func(context.Context, *slog.Logger, string) (resolver.RAClient, error) {
	return func(
		ctx context.Context,
		log *slog.Logger,
		iface string,
	) (resolver.RAClient, error) {
		if open == nil {
			return nil, errRAOpenerRequired
		}

		client, err := open(iface, log)
		if err != nil {
			log.WarnContext(ctx, "netlink: open RA client failed", "iface", iface, "err", err)

			return nil, fmt.Errorf("open RA client on %s: %w", iface, err)
		}

		return &raClientAdapter{inner: client}, nil
	}
}

func (a *raClientAdapter) ReceiveRDNSS(
	ctx context.Context,
	timeout time.Duration,
	solicit bool,
) ([]resolver.RDNSSOption, netip.Addr, error) {
	advertisement, router, err := a.inner.ReceiveRawRA(ctx, timeout, solicit)
	if err != nil {
		slog.WarnContext(ctx, "netlink: receive RA failed", "err", err)

		return nil, router, fmt.Errorf("receive RA: %w", err)
	}

	if advertisement == nil {
		return nil, router, nil
	}

	var options []resolver.RDNSSOption

	for _, option := range advertisement.Options {
		value, ok := option.(*ndp.RecursiveDNSServer)
		if !ok {
			continue
		}

		options = append(
			options,
			resolver.RDNSSOption{
				Lifetime: value.Lifetime,
				Servers:  value.Servers,
			},
		)
	}

	return options, router, nil
}

func (a *raClientAdapter) Close() error {
	if err := a.inner.Close(); err != nil {
		slog.Warn("netlink: close RA client failed", "err", err)

		return fmt.Errorf("close RA client: %w", err)
	}

	return nil
}
