// Package probe implements Linux network probe, packet
// capture, and Cloudflare pool health backends for
// core/observation and core/health.
package probe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/core/observation"
)

// RouteLookupFunc queries the kernel routing table for a destination,
// source, and firewall mark without importing backends/netlink.
type RouteLookupFunc func(
	ctx context.Context,
	log *slog.Logger,
	family string,
	dest string,
	source string,
	mark uint32,
) (observation.RouteResult, bool, error)

var errRouteLookupRequired = errors.New("probe route lookup callback is required")

// ObservationBackend implements core/observation.Backend
// using Linux probes, raw packet captures, and
// Cloudflare pool health API queries.
type ObservationBackend struct {
	routeLookup RouteLookupFunc
}

// NewObservationBackend creates the Linux observation
// probe and capture backend.
//
// Callstack: start > runtime > [probe backend]
//
// Called by:
//
//	HealthRunner.startModule (health_service.go)
//	integration tests
//
// What it does:
//  1. Returns an ObservationBackend implementing
//     core/observation.Backend.
//
// Example:
//
//	HealthService injects NewObservationBackend into
//	core/health so recurring checks run live probes.
func NewObservationBackend(routeLookup RouteLookupFunc) ObservationBackend {
	return ObservationBackend{routeLookup: routeLookup}
}

// HTTPProbe executes a bound HTTP probe via netif.
//
// Callstack: observation > [probe] > netif
//
// Called by:
//
//	Executor.http (core/observation/executor.go)
//
// Calls:
//   - netif.HTTPProbe (in netif)
//
// What it does:
//  1. Forwards spec to netif.HTTPProbe and maps the
//     result into observation.HTTPProbeResult.
//
// Example:
//
//	Probing http://example.test on enwan0 returns the
//	HTTP status code, body, and local socket tuple.
func (ObservationBackend) HTTPProbe(
	ctx context.Context,
	spec observation.HTTPProbeSpec,
) (observation.HTTPProbeResult, error) {
	result, err := HTTPProbe(
		ctx,
		HTTPProbeSpec{
			Interface: spec.Interface,
			Family:    spec.Family,
			Source:    spec.Source,
			URL:       spec.URL,
			Method:    spec.Method,
			Timeout:   spec.Timeout,
		},
	)
	out := observation.HTTPProbeResult{
		Source:          result.Source,
		Destination:     result.Destination,
		SourcePort:      result.SourcePort,
		DestinationPort: result.DestinationPort,
		StatusCode:      result.StatusCode,
		Body:            result.Body,
	}
	if err != nil {
		slog.WarnContext(ctx, "probe: http probe failed", "url", spec.URL, "err", err)

		return out, fmt.Errorf("http probe %s: %w", spec.URL, err)
	}

	return out, nil
}

// DNSProbe executes a bound DNS query via netif.
//
// Callstack: observation > [probe] > netif
//
// Called by:
//
//	Executor.dns (core/observation/executor.go)
//
// Calls:
//   - netif.DNSProbe (in netif)
//
// What it does:
//  1. Forwards spec to netif.DNSProbe and maps the
//     result into observation.DNSProbeResult.
//
// Example:
//
//	Querying example.test at 1.1.1.1:53 returns the
//	resolved addresses and local source IP.
func (ObservationBackend) DNSProbe(
	ctx context.Context,
	spec observation.DNSProbeSpec,
) (observation.DNSProbeResult, error) {
	result, err := DNSProbe(
		ctx,
		DNSProbeSpec{
			Interface: spec.Interface,
			Family:    spec.Family,
			Source:    spec.Source,
			Server:    spec.Server,
			Name:      spec.Name,
			Timeout:   spec.Timeout,
		},
	)
	out := observation.DNSProbeResult{
		Source:    result.Source,
		Server:    result.Server,
		Addresses: result.Addresses,
	}
	if err != nil {
		slog.WarnContext(ctx, "probe: dns probe failed", "name", spec.Name, "err", err)

		return out, fmt.Errorf("dns probe %s: %w", spec.Name, err)
	}

	return out, nil
}

// PingProbe executes one bound ICMP echo probe.
//
// Callstack: observation > [probe] > netif
//
// Called by:
//
//	Executor.ping (core/observation/executor.go)
//
// Calls:
//   - netif.PingProbe (in netif)
//
// What it does:
//  1. Runs netif.PingProbe and returns the observed
//     source IP address.
//
// Example:
//
//	Pinging 192.0.2.10 on enwan0 returns the chosen
//	source IP when an echo reply arrives.
func (ObservationBackend) PingProbe(
	ctx context.Context,
	iface string,
	source netip.Addr,
	dest netip.Addr,
	timeout time.Duration,
) (observation.PingProbeResult, error) {
	result, err := PingProbe(ctx, iface, source, dest, timeout)
	out := observation.PingProbeResult{Source: result.Source}
	if err != nil {
		slog.WarnContext(ctx, "probe: ping probe failed", "dest", dest, "err", err)

		return out, fmt.Errorf("ping probe %s: %w", dest, err)
	}

	return out, nil
}

// DialProbe opens a bound TCP connection for banner
// probing.
//
// Callstack: observation > [probe] > netif
//
// Called by:
//
//	Executor.sshBanner (core/observation/executor.go)
//
// Calls:
//   - netif.DialProbe (in netif)
//
// What it does:
//  1. Delegates TCP dialing to netif.DialProbe.
//
// Example:
//
//	Dialing 192.0.2.20:22 on enwan0 opens a TCP socket
//	for SSH banner inspection.
func (ObservationBackend) DialProbe(
	ctx context.Context,
	iface string,
	source netip.Addr,
	family string,
	target string,
	timeout time.Duration,
) (net.Conn, error) {
	conn, err := DialProbe(ctx, iface, source, family, target, timeout)
	if err != nil {
		slog.WarnContext(ctx, "probe: dial probe failed", "target", target, "err", err)

		return nil, fmt.Errorf("dial probe %s: %w", target, err)
	}

	return conn, nil
}

// RouteLookup resolves the kernel route for dest.
//
// Callstack: observation > [probe] > netif
//
// Called by:
//
//	Executor.route (core/observation/executor.go)
//
// Calls:
//   - netif.RouteLookup (in netif)
//
// What it does:
//  1. Queries netif.RouteLookup and returns the
//     outgoing interface name and gateway IP.
//
// Example:
//
//	Looking up 198.51.100.1 returns OIF "enwan0" and
//	gateway "192.0.2.1".
func (b ObservationBackend) RouteLookup(
	ctx context.Context,
	log *slog.Logger,
	family string,
	dest string,
	source string,
	mark uint32,
) (observation.RouteResult, bool, error) {
	if b.routeLookup == nil {
		return observation.RouteResult{}, false, errRouteLookupRequired
	}

	out, found, err := b.routeLookup(ctx, log, family, dest, source, mark)
	if err != nil {
		slog.WarnContext(ctx, "probe: route lookup failed", "dest", dest, "err", err)

		return out, found, fmt.Errorf("route lookup %s: %w", dest, err)
	}

	return out, found, nil
}

// CloudflarePoolHealth reads regional and origin health
// for one Cloudflare load balancer pool.
//
// Callstack: observation > [probe] > cloudflare
//
// Called by:
//
//	Executor.cloudflarePool (core/observation/cloudflare.go)
//
// Calls:
//   - readCloudflarePoolHealth (cloudflare.go)
//
// What it does:
//  1. Validates the credential file and queries the
//     Cloudflare Pool Health API.
//
// Example:
//
//	Pool "pool-1" with one healthy origin returns one
//	region entry and one healthy origin entry.
func (ObservationBackend) CloudflarePoolHealth(
	ctx context.Context,
	accountID string,
	tokenFile string,
	poolID string,
) (observation.PoolHealth, observation.Availability, string) {
	return readCloudflarePoolHealth(ctx, accountID, tokenFile, poolID)
}

// OpenIngressCapture opens a raw packet capture socket
// on the provider bridge port.
//
// Callstack: observation > [probe] > packet
//
// Called by:
//
//	Executor.openDistributionCaptures (core/observation/distribution.go)
//
// Calls:
//   - openIngressCapture (capture.go)
//
// What it does:
//  1. Verifies bridge port membership and MAC FDB
//     state, then opens a timestamped AF_PACKET socket.
//
// Example:
//
//	Capturing on br-wan records TCP SYN frames with
//	kernel SO_TIMESTAMPNS_NEW timestamps.
func (ObservationBackend) OpenIngressCapture(
	ctx context.Context,
	log *slog.Logger,
	provider observation.ProviderIngress,
	limit int,
	notify chan<- struct{},
) (observation.IngressCapture, error) {
	capture, err := openIngressCapture(ctx, log, provider, limit, notify)
	if err != nil {
		return observation.IngressCapture{}, err
	}

	return observation.IngressCapture{
		Ready:  capture.readySnapshot,
		Frames: capture.capturedFrames,
		Finish: capture.finish,
	}, nil
}
