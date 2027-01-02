package observation

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// HTTPProbeSpec defines one bound HTTP probe request.
type HTTPProbeSpec struct {
	Interface string
	Family    string
	Source    netip.Addr
	URL       string
	Method    string
	Timeout   time.Duration
}

// HTTPProbeResult records the reply and local tuple of
// one HTTP probe.
type HTTPProbeResult struct {
	Source          netip.Addr
	Destination     netip.Addr
	SourcePort      uint16
	DestinationPort uint16
	StatusCode      int
	Body            string
}

// DNSProbeSpec defines one bound DNS resolver query.
type DNSProbeSpec struct {
	Interface string
	Family    string
	Source    netip.Addr
	Server    string
	Name      string
	Timeout   time.Duration
}

// DNSProbeResult records resolved addresses and tuple.
type DNSProbeResult struct {
	Source    netip.Addr
	Server    netip.Addr
	Addresses []netip.Addr
}

// PingProbeResult records the source address used for
// one ICMP echo probe.
type PingProbeResult struct {
	Source netip.Addr
}

// RouteResult records the kernel-selected outgoing
// interface and gateway for one destination.
type RouteResult struct {
	OIF     string
	Gateway string
}

// IngressCapture reads captured TCP SYN frames on a
// provider or transit bridge port.
type IngressCapture struct {
	Ready  func() CaptureReady
	Frames func() []TCPIngress
	Finish func() error
}

// Backend executes host-level network probes, route
// lookups, Cloudflare API reads, and packet captures.
type Backend interface {
	HTTPProbe(ctx context.Context, spec HTTPProbeSpec) (HTTPProbeResult, error)
	DNSProbe(ctx context.Context, spec DNSProbeSpec) (DNSProbeResult, error)
	PingProbe(
		ctx context.Context,
		iface string,
		source netip.Addr,
		dest netip.Addr,
		timeout time.Duration,
	) (PingProbeResult, error)
	DialProbe(
		ctx context.Context,
		iface string,
		source netip.Addr,
		family string,
		target string,
		timeout time.Duration,
	) (net.Conn, error)
	RouteLookup(
		ctx context.Context,
		log *slog.Logger,
		family string,
		dest string,
		source string,
		mark uint32,
	) (RouteResult, bool, error)
	CloudflarePoolHealth(
		ctx context.Context,
		accountID string,
		tokenFile string,
		poolID string,
	) (PoolHealth, Availability, string)
	OpenIngressCapture(
		ctx context.Context,
		log *slog.Logger,
		provider ProviderIngress,
		limit int,
		notify chan<- struct{},
	) (IngressCapture, error)
}
