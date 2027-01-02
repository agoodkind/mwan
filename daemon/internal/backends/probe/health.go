package probe

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/daemon/internal/netif"
)

// HealthClient implements core/health.ProbeClient using
// Linux netif ICMP and HTTP probes.
type HealthClient struct{}

// NewHealthClient creates a Linux ICMP and HTTP probe
// client for core/health.
//
// Callstack: start > runtime > [health probe client]
//
// Called by:
//
//	HealthRunner.startModule (health_service.go)
//
// What it does:
//  1. Returns a HealthClient backed by netif Ping4,
//     Ping6, HTTPCheck4, and HTTPCheck6.
//
// Example:
//
//	HealthService wires NewHealthClient into
//	health.Dependencies for live uplink probing.
func NewHealthClient() HealthClient {
	return HealthClient{}
}

// Ping4 sends an IPv4 ICMP echo request on iface.
//
// Callstack: health > probe > [ping4] > netif
//
// Called by:
//
//	Module.probeTargets (core/health/health.go)
//
// Calls:
//   - netif.Ping4 (in netif)
//
// What it does:
//  1. Sends one bound IPv4 ICMP echo to target.
//
// Example:
//
//	Pinging 1.1.1.1 on enwan0 returns RTT on reply.
func (HealthClient) Ping4(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	rtt, err := netif.Ping4(ctx, iface, target, timeout)
	if err != nil {
		slog.WarnContext(ctx, "probe: ping4 failed", "iface", iface, "target", target, "err", err)

		return rtt, fmt.Errorf("ping4 %s on %s: %w", target, iface, err)
	}

	return rtt, nil
}

// Ping6 sends an IPv6 ICMP echo request on iface.
//
// Callstack: health > probe > [ping6] > netif
//
// Called by:
//
//	Module.probeTargets (core/health/health.go)
//
// Calls:
//   - netif.Ping6 (in netif)
//
// What it does:
//  1. Sends one bound IPv6 ICMP echo to target.
//
// Example:
//
//	Pinging 2606:4700:4700::1111 on enwan0 returns
//	RTT on reply.
func (HealthClient) Ping6(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	rtt, err := netif.Ping6(ctx, iface, target, timeout)
	if err != nil {
		slog.WarnContext(ctx, "probe: ping6 failed", "iface", iface, "target", target, "err", err)

		return rtt, fmt.Errorf("ping6 %s on %s: %w", target, iface, err)
	}

	return rtt, nil
}

// HTTPCheck4 runs an IPv4-forced HTTP check on iface.
//
// Callstack: health > probe > [http4] > netif
//
// Called by:
//
//	Module.probeHTTPURLs (core/health/health.go)
//
// Calls:
//   - netif.HTTPCheck4 (in netif)
//
// What it does:
//  1. Issues an IPv4 HTTP request bound to iface.
//
// Example:
//
//	Checking https://1.1.1.1 on enwan0 returns HTTP
//	status 200 when reachable.
func (HealthClient) HTTPCheck4(
	ctx context.Context,
	iface string,
	url string,
	timeout time.Duration,
) (int, error) {
	status, err := netif.HTTPCheck4(ctx, iface, url, timeout)
	if err != nil {
		slog.WarnContext(ctx, "probe: http4 failed", "iface", iface, "url", url, "err", err)

		return status, fmt.Errorf("http4 %s on %s: %w", url, iface, err)
	}

	return status, nil
}

// HTTPCheck6 runs an IPv6-forced HTTP check on iface.
//
// Callstack: health > probe > [http6] > netif
//
// Called by:
//
//	Module.probeHTTPURLs (core/health/health.go)
//
// Calls:
//   - netif.HTTPCheck6 (in netif)
//
// What it does:
//  1. Issues an IPv6 HTTP request bound to iface.
//
// Example:
//
//	Checking https://example.test on enwan0 over IPv6
//	returns HTTP status 200 when reachable.
func (HealthClient) HTTPCheck6(
	ctx context.Context,
	iface string,
	url string,
	timeout time.Duration,
) (int, error) {
	status, err := netif.HTTPCheck6(ctx, iface, url, timeout)
	if err != nil {
		slog.WarnContext(ctx, "probe: http6 failed", "iface", iface, "url", url, "err", err)

		return status, fmt.Errorf("http6 %s on %s: %w", url, iface, err)
	}

	return status, nil
}
