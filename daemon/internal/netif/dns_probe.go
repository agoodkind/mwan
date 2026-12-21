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
)

var (
	errUnsupportedDNSFamily = errors.New("unsupported DNS family")
	errDNSServerFamily      = errors.New("DNS server does not match family")
)

// DNSProbeSpec requires an explicit resolver destination and source binding.
type DNSProbeSpec struct {
	Interface string
	Family    string
	Source    netip.Addr
	Server    string
	Name      string
	Timeout   time.Duration
}

// DNSProbeResult records resolver replies and the actual query socket
// endpoints.
type DNSProbeResult struct {
	Addresses []netip.Addr
	Source    netip.Addr
	Server    netip.Addr
}

// DNSProbe queries spec.Server for spec.Name through a bound [net.Resolver]
// during WAN health and resolver-verification checks.
//
// It binds the dialer to spec.Interface and spec.Source when set, enforces
// that spec.Server matches spec.Family, and bounds the lookup with
// spec.Timeout. Returns the resolved addresses and observed socket endpoints
// or logs a warning and returns a wrapped error on failure.
//
// Example:
//
//	Input:  IPv4 query for example.com to 1.1.1.1:53 bound to enatt0
//	Output: DNSProbeResult containing resolved IPv4 addresses and source IP.
func DNSProbe(ctx context.Context, spec DNSProbeSpec) (DNSProbeResult, error) {
	observed, err := dnsProbe(ctx, spec)
	if err != nil {
		slog.WarnContext(ctx, "DNS probe failed", "err", err)
	}

	return observed, err
}

func dnsProbe(ctx context.Context, spec DNSProbeSpec) (DNSProbeResult, error) {
	var result DNSProbeResult
	var resultMutex sync.Mutex
	lookupNetwork := "ip4"
	networkSuffix := "4"
	if spec.Family == string(httpFamilyV6) {
		lookupNetwork = "ip6"
		networkSuffix = "6"
	} else if spec.Family != tunnelEndpointRouteFamily {
		slog.WarnContext(
			ctx,
			"unsupported DNS family",
			"family",
			spec.Family,
			"err",
			errUnsupportedDNSFamily,
		)

		return result, fmt.Errorf("%w: %q", errUnsupportedDNSFamily, spec.Family)
	}

	server, err := netip.ParseAddrPort(spec.Server)
	if err != nil {
		slog.WarnContext(ctx, "parse DNS server failed", "server", spec.Server, "err", err)

		return result, fmt.Errorf("DNS server: %w", err)
	}

	if server.Addr().Is4() != (networkSuffix == "4") {
		slog.WarnContext(
			ctx,
			"DNS server family mismatch",
			"family",
			spec.Family,
			"err",
			errDNSServerFamily,
		)

		return result, fmt.Errorf("%w: %q", errDNSServerFamily, spec.Family)
	}

	resolver := buildDNSResolver(spec, server, networkSuffix, &result, &resultMutex)
	queryContext, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	addresses, err := resolver.LookupNetIP(queryContext, lookupNetwork, spec.Name)
	resultMutex.Lock()
	observed := result
	resultMutex.Unlock()
	observed.Addresses = addresses
	if err != nil {
		slog.WarnContext(ctx, "DNS lookup failed", "name", spec.Name, "err", err)

		return observed, fmt.Errorf("query configured DNS server: %w", err)
	}

	return observed, nil
}

func buildDNSResolver(
	spec DNSProbeSpec,
	server netip.AddrPort,
	networkSuffix string,
	result *DNSProbeResult,
	resultMutex *sync.Mutex,
) *net.Resolver {
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(dialContext context.Context, network, _ string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: spec.Timeout}
			if spec.Interface != "" {
				dialer.Control = bindToDevice(spec.Interface, slog.Default())
			}

			if spec.Source.IsValid() {
				if network == "tcp" {
					dialer.LocalAddr = &net.TCPAddr{
						IP:   spec.Source.AsSlice(),
						Zone: spec.Source.Zone(),
						Port: 0,
					}
				} else {
					dialer.LocalAddr = &net.UDPAddr{
						IP:   spec.Source.AsSlice(),
						Zone: spec.Source.Zone(),
						Port: 0,
					}
				}
			}

			connection, dialErr := dialer.DialContext(
				dialContext,
				network+networkSuffix,
				server.String(),
			)
			if dialErr != nil {
				slog.WarnContext(
					dialContext,
					"dial DNS server failed",
					"server",
					server,
					"err",
					dialErr,
				)

				return nil, fmt.Errorf("dial configured DNS server: %w", dialErr)
			}

			// A single requested address family queries one server. TCP fallback
			// uses the same source address and destination as the UDP request.
			resultMutex.Lock()
			switch address := connection.LocalAddr().(type) {
			case *net.UDPAddr:
				result.Source = address.AddrPort().Addr().Unmap()
			case *net.TCPAddr:
				result.Source = address.AddrPort().Addr().Unmap()
			}

			result.Server = server.Addr()
			resultMutex.Unlock()

			return connection, nil
		},
	}
}
