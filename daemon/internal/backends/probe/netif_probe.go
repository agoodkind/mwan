package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/core/kernel/netpolicy"
)

const (
	icmpReadBufferBytes    = 1500
	icmpV4Protocol         = 1
	icmpV6Protocol         = 58
	icmpEchoIDMask         = 0xffff
	icmpEchoSeqMask        = 0x7fff
	httpResponseMaxLen     = 4 * 1024
	ipv4UnspecifiedGateway = "0.0.0.0"
)

type httpAddressFamily string

const (
	httpFamilyAny httpAddressFamily = ""
	httpFamilyV4  httpAddressFamily = "inet"
	httpFamilyV6  httpAddressFamily = "inet6"
)

var (
	errPing4TargetNotIPv4       = errors.New("Ping4 target is not IPv4")
	errPing6TargetNotIPv6       = errors.New("PingICMP6 target is not IPv6")
	errUnexpectedPacketConnType = errors.New("bind v6 probe: unexpected packet conn type")
	errUnexpectedHTTPTransport  = errors.New("HTTP default transport has unexpected type")
	errHTTPResponseBodyTooLarge = errors.New("HTTP response body exceeds 4 KiB")
	errUnsupportedAddressFamily = errors.New("unsupported address family")
	errUnsupportedDNSFamily     = errors.New("unsupported DNS family")
	errDNSServerFamily          = errors.New("DNS server does not match family")
)

// HTTPResult holds the status code and trimmed
// body returned by an HTTP probe.
type HTTPResult struct {
	StatusCode int
	Body       string
}

// PingProbeResult holds the round-trip time and
// observed source address of an ICMP echo probe.
type PingProbeResult struct {
	RoundTripTime time.Duration
	Source        netip.Addr
}

// HTTPProbeSpec configures a direct HTTP probe and
// its socket binding.
type HTTPProbeSpec struct {
	Interface string
	Family    string
	Source    netip.Addr
	URL       string
	Method    string
	Timeout   time.Duration
}

// HTTPProbeResult extends HTTPResult with the
// connected local and remote socket endpoints.
type HTTPProbeResult struct {
	HTTPResult

	Source          netip.Addr
	Destination     netip.Addr
	SourcePort      uint16
	DestinationPort uint16
	Connected       bool
}

// DNSProbeSpec configures a bound DNS lookup.
type DNSProbeSpec struct {
	Interface string
	Family    string
	Source    netip.Addr
	Server    string
	Name      string
	Timeout   time.Duration
}

// DNSProbeResult holds resolved addresses and the
// observed query socket endpoints.
type DNSProbeResult struct {
	Addresses []netip.Addr
	Source    netip.Addr
	Server    netip.Addr
}

// V6Probe sends interface-bound ICMPv6 Echo
// Requests and waits for matching replies.
type V6Probe struct {
	iface string
	log   *slog.Logger
}

// NewV6Probe creates an ICMPv6 echo prober bound
// to iface.
//
// Callstack: probe > [NewV6Probe]
//
// Called by:
//   - Ping6 (netif_probe.go)
//   - PingProbe (netif_probe.go)
//
// What it does:
//  1. Stores iface and a scoped logger. Socket
//     creation waits until PingICMP6 executes.
//
// Example:
//
//	NewV6Probe("enwan0", nil) pins ICMPv6 probes
//	to enwan0.
func NewV6Probe(
	iface string,
	log *slog.Logger,
) *V6Probe {
	if log == nil {
		log = slog.Default()
	}

	return &V6Probe{
		iface: iface,
		log:   log.With("component", "v6probe", "iface", iface),
	}
}

// PingICMP6 sends one ICMPv6 Echo Request to
// target over the configured interface.
//
// Callstack: health > probe > [PingICMP6]
//
// Called by:
//   - Ping6 (netif_probe.go)
//
// Calls:
//   - pingICMP6Source (netif_probe.go)
//
// What it does:
//  1. Sends an echo request bounded by timeout
//     and returns the measured round-trip time.
//
// Example:
//
//	Pinging 2606:4700:4700::1111 over enwan0
//	returns RTT on reply.
func (p *V6Probe) PingICMP6(
	ctx context.Context,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	result, err := p.pingICMP6Source(
		ctx,
		netip.Addr{},
		target,
		timeout,
		false,
	)

	return result.RoundTripTime, err
}

// Ping4 sends one interface-bound ICMPv4 Echo
// Request to target without invoking ping.
//
// Callstack: health > probe > [Ping4]
//
// Called by:
//   - HealthClient.Ping4 (health.go)
//
// Calls:
//   - ping4Source (netif_probe.go)
//
// What it does:
//  1. Sends one raw ICMPv4 echo bound to iface
//     and returns the measured round-trip time.
//
// Example:
//
//	Pinging 1.1.1.1 over enwan0 returns RTT or
//	context.DeadlineExceeded on timeout.
func Ping4(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	result, err := ping4Source(
		ctx,
		slog.Default(),
		iface,
		netip.Addr{},
		target,
		timeout,
		false,
	)

	return result.RoundTripTime, err
}

// Ping6 sends one interface-bound ICMPv6 Echo
// Request to target.
//
// Callstack: health > probe > [Ping6]
//
// Called by:
//   - HealthClient.Ping6 (health.go)
//
// Calls:
//   - NewV6Probe (netif_probe.go)
//
// What it does:
//  1. Delegates to V6Probe.PingICMP6 on iface.
//
// Example:
//
//	Pinging 2606:4700:4700::1111 over enwan0
//	checks IPv6 transit.
func Ping6(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	return NewV6Probe(iface, slog.Default()).PingICMP6(ctx, target, timeout)
}

// PingProbe sends an ICMPv4 or ICMPv6 echo probe
// bound to iface and optional source.
//
// Callstack: observation > probe > [PingProbe]
//
// Called by:
//   - ObservationBackend.PingProbe (observation.go)
//
// Calls:
//   - ping4Source (netif_probe.go)
//   - NewV6Probe (netif_probe.go)
//
// What it does:
//  1. Captures the kernel-selected source address
//     from the echo reply control message.
//
// Example:
//
//	Probing 1.1.1.1 on enwan0 reports RTT and the
//	selected egress IPv4 address.
func PingProbe(
	ctx context.Context,
	iface string,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
) (PingProbeResult, error) {
	if target.Is4() {
		return ping4Source(ctx, slog.Default(), iface, source, target, timeout, true)
	}

	return NewV6Probe(iface, slog.Default()).pingICMP6Source(ctx, source, target, timeout, true)
}

// HTTPCheck4 sends an IPv4-only HTTP GET request
// bound to iface and discards the response body.
//
// Callstack: health > probe > [HTTPCheck4]
//
// Called by:
//   - HealthClient.HTTPCheck4 (health.go)
//
// Calls:
//   - httpGet (netif_probe.go)
//
// What it does:
//  1. Sends an IPv4 GET and returns the status
//     code without applying the 4 KiB body cap.
//
// Example:
//
//	Checking a 204 endpoint over enwan0 returns
//	status 204 when IPv4 transit works.
func HTTPCheck4(
	ctx context.Context,
	iface string,
	url string,
	timeout time.Duration,
) (int, error) {
	result, err := httpGet(
		ctx,
		slog.Default(),
		iface,
		string(httpFamilyV4),
		url,
		timeout,
		false,
		"HTTPCheck4",
	)
	if err != nil {
		return 0, err
	}

	return result.StatusCode, nil
}

// HTTPCheck6 sends an IPv6-only HTTP GET request
// bound to iface and discards the response body.
//
// Callstack: health > probe > [HTTPCheck6]
//
// Called by:
//   - HealthClient.HTTPCheck6 (health.go)
//
// Calls:
//   - httpGet (netif_probe.go)
//
// What it does:
//  1. Sends an IPv6 GET and returns the status
//     code without applying the 4 KiB body cap.
//
// Example:
//
//	Checking a 204 endpoint over enwan0 returns
//	status 204 when IPv6 transit works.
func HTTPCheck6(
	ctx context.Context,
	iface string,
	url string,
	timeout time.Duration,
) (int, error) {
	result, err := httpGet(
		ctx,
		slog.Default(),
		iface,
		string(httpFamilyV6),
		url,
		timeout,
		false,
		"HTTPCheck6",
	)
	if err != nil {
		return 0, err
	}

	return result.StatusCode, nil
}

// DialProbe opens a source-bound and
// interface-bound TCP connection for diagnostics.
//
// Callstack: observation > probe > [DialProbe]
//
// Called by:
//   - ObservationBackend.DialProbe (observation.go)
//
// Calls:
//   - httpNetwork (netif_probe.go)
//   - bindToDevice (netif_probe.go)
//
// What it does:
//  1. Selects tcp, tcp4, or tcp6 from family.
//  2. Binds socket to iface and source when set.
//
// Example:
//
//	Dialing 198.51.100.10:443 on enwan0 returns
//	an open connection for endpoint inspection.
func DialProbe(
	ctx context.Context,
	iface string,
	source netip.Addr,
	family string,
	address string,
	timeout time.Duration,
) (net.Conn, error) {
	network, err := httpNetwork(family)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: timeout}
	if iface != "" {
		dialer.Control = bindToDevice(iface, slog.Default())
	}

	if source.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{
			IP:   source.AsSlice(),
			Zone: source.Zone(),
			Port: 0,
		}
	}

	connection, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		slog.WarnContext(ctx, "TCP observation dial failed", "iface", iface, "err", err)

		return nil, fmt.Errorf("TCP observation dial: %w", err)
	}

	return connection, nil
}

// HTTPProbe executes a direct, non-redirecting
// HTTP probe and records socket endpoints.
//
// Callstack: observation > probe > [HTTPProbe]
//
// Called by:
//   - ObservationBackend.HTTPProbe (observation.go)
//
// Calls:
//   - executeHTTPRequest (netif_probe.go)
//
// What it does:
//  1. Disables proxies and keep-alives so every
//     probe opens a fresh socket.
//  2. Reads up to 4 KiB and rejects larger bodies.
//
// Example:
//
//	GET http://198.51.100.20/ip on enwan0 returns
//	status, trimmed body, and source port.
func HTTPProbe(
	ctx context.Context,
	spec HTTPProbeSpec,
) (HTTPProbeResult, error) {
	observed, err := executeHTTPRequest(ctx, slog.Default(), spec, true, true)
	if err != nil {
		slog.WarnContext(ctx, "HTTP request failed", "method", spec.Method, "err", err)
	}

	return observed, err
}

// DNSProbe queries spec.Server for spec.Name
// through a bound [net.Resolver].
//
// Callstack: observation > probe > [DNSProbe]
//
// Called by:
//   - ObservationBackend.DNSProbe (observation.go)
//
// Calls:
//   - buildDNSResolver (netif_probe.go)
//
// What it does:
//  1. Validates that spec.Server matches
//     spec.Family ("inet" or "inet6").
//  2. Runs LookupNetIP under spec.Timeout and
//     captures observed local and server IPs.
//
// Example:
//
//	Querying example.com via 1.1.1.1:53 on enwan0
//	returns resolved IPv4 addresses and source IP.
func DNSProbe(
	ctx context.Context,
	spec DNSProbeSpec,
) (DNSProbeResult, error) {
	observed, err := dnsProbe(ctx, spec)
	if err != nil {
		slog.WarnContext(ctx, "DNS probe failed", "err", err)
	}

	return observed, err
}

func probeDialError(cause error) error {
	var socketError *os.SyscallError
	if errors.As(cause, &socketError) &&
		socketError.Syscall == "socket" {
		setupErr := probeSetupError(cause)
		slog.Warn("probe: socket setup failed", "err", setupErr)

		return fmt.Errorf("probe socket setup: %w", setupErr)
	}

	return cause
}

func dialHTTPProbe(
	ctx context.Context,
	dialer *net.Dialer,
	network string,
	address string,
) (net.Conn, error) {
	connection, err := dialer.DialContext(ctx, network, address)

	return connection, probeDialError(err)
}

func ping4Source(
	ctx context.Context,
	logger *slog.Logger,
	iface string,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
	observe bool,
) (PingProbeResult, error) {
	log := logger.With(
		"component",
		"ping4",
		"iface",
		iface,
		"target",
		target.String(),
		"timeout_ms",
		timeout.Milliseconds(),
	)
	if !target.Is4() {
		log.WarnContext(ctx, "probe: Ping4 target is not IPv4", "err", errPing4TargetNotIPv4)

		return PingProbeResult{}, probeSetupError(
			fmt.Errorf("%w: %q", errPing4TargetNotIPv4, target),
		)
	}

	listenConfig := net.ListenConfig{}
	if iface != "" {
		listenConfig.Control = bindToDevice(iface, logger)
	}

	listenAddress := ipv4UnspecifiedGateway
	if source.IsValid() {
		listenAddress = source.String()
	}

	connection, err := listenConfig.ListenPacket(ctx, "ip4:icmp", listenAddress)
	if err != nil {
		log.WarnContext(ctx, "probe: Ping4 ListenPacket failed", "err", err)

		return PingProbeResult{}, probeSetupError(fmt.Errorf("Ping4 ListenPacket: %w", err))
	}

	defer func() {
		_ = connection.Close()
	}()

	packetConnection := ipv4.NewPacketConn(connection)
	if observe {
		if err := packetConnection.SetControlMessage(ipv4.FlagDst, true); err != nil {
			return PingProbeResult{}, probeSetupError(fmt.Errorf("Ping4 source metadata: %w", err))
		}
	}

	startTime := time.Now()
	message, echoID, sequence := newEchoRequest4(startTime)
	packet, err := message.Marshal(nil)
	if err != nil {
		return PingProbeResult{}, probeSetupError(fmt.Errorf("Ping4 marshal echo: %w", err))
	}

	deadline := startTime.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok &&
		ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	if err := connection.SetReadDeadline(deadline); err != nil {
		return PingProbeResult{}, probeSetupError(fmt.Errorf("Ping4 SetReadDeadline: %w", err))
	}

	destination := &net.IPAddr{IP: target.AsSlice()}
	if _, err := connection.WriteTo(packet, destination); err != nil {
		return PingProbeResult{}, fmt.Errorf("Ping4 WriteTo(%s): %w", target, err)
	}

	return readPing4Reply(
		ctx,
		logger,
		log,
		connection,
		packetConnection,
		startTime,
		target,
		echoID,
		sequence,
		observe,
	)
}

func readPing4Reply(
	ctx context.Context,
	logger *slog.Logger,
	log *slog.Logger,
	connection net.PacketConn,
	packetConnection *ipv4.PacketConn,
	startTime time.Time,
	target netip.Addr,
	echoID int,
	sequence int,
	observe bool,
) (PingProbeResult, error) {
	readBuffer := make([]byte, icmpReadBufferBytes)

	for {
		select {
		case <-ctx.Done():
			log.WarnContext(ctx, "probe: Ping4 context cancelled", "err", ctx.Err())

			return PingProbeResult{}, fmt.Errorf("Ping4: %w", ctx.Err())
		default:
		}

		var bytesRead int
		var peer net.Addr
		var readError error
		var control *ipv4.ControlMessage
		if observe {
			bytesRead, control, peer, readError = packetConnection.ReadFrom(readBuffer)
		} else {
			bytesRead, peer, readError = connection.ReadFrom(readBuffer)
		}

		roundTripTime := time.Since(startTime)
		if readError != nil {
			return PingProbeResult{}, classifyPingReadError(ctx, logger, readError)
		}

		if !matchesProbeReply4(readBuffer[:bytesRead], peer, target, echoID, sequence) {
			continue
		}

		result := PingProbeResult{
			RoundTripTime: roundTripTime,
			Source:        netip.Addr{},
		}
		if observe && control != nil {
			result.Source, _ = netip.AddrFromSlice(control.Dst)
		}

		return result, nil
	}
}

func (p *V6Probe) pingICMP6Source(
	ctx context.Context,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
	observe bool,
) (PingProbeResult, error) {
	opLog := p.log.With(
		"op",
		"PingICMP6",
		"target",
		target.String(),
		"timeout_ms",
		timeout.Milliseconds(),
	)
	if !target.Is6() {
		opLog.WarnContext(ctx, "v6probe: target is not IPv6", "err", errPing6TargetNotIPv6)

		return PingProbeResult{}, probeSetupError(
			fmt.Errorf("%w: %q", errPing6TargetNotIPv6, target),
		)
	}

	conn, err := p.openICMP6Conn(ctx, opLog, source, target, timeout, observe)
	if err != nil {
		return PingProbeResult{}, err
	}
	defer conn.Close()

	startTime := time.Now()
	msg, echoID, seq := newEchoRequest6(startTime)
	writeBuf, err := msg.Marshal(nil)
	if err != nil {
		return PingProbeResult{}, probeSetupError(fmt.Errorf("marshal echo: %w", err))
	}

	if err := conn.SetReadDeadline(startTime.Add(timeout)); err != nil {
		return PingProbeResult{}, probeSetupError(fmt.Errorf("SetReadDeadline: %w", err))
	}

	dst := &net.IPAddr{IP: target.AsSlice()}
	if _, err := conn.WriteTo(writeBuf, dst); err != nil {
		return PingProbeResult{}, fmt.Errorf("WriteTo(%s): %w", target, err)
	}

	return p.readICMP6Reply(ctx, opLog, conn, startTime, target, echoID, seq, observe)
}

func (p *V6Probe) openICMP6Conn(
	ctx context.Context,
	opLog *slog.Logger,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
	observe bool,
) (*icmp.PacketConn, error) {
	listenAddress := "::"
	if source.IsValid() {
		listenAddress = source.String()
	}

	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", listenAddress)
	if err != nil {
		p.log.WarnContext(
			ctx,
			"v6probe: ListenPacket failed",
			"target",
			target.String(),
			"timeout_ms",
			timeout.Milliseconds(),
			"err",
			err,
		)

		return nil, probeSetupError(fmt.Errorf("ListenPacket: %w", err))
	}

	if p.iface != "" {
		if err := p.bindProbeToDevice(ctx, conn); err != nil {
			_ = conn.Close()

			return nil, probeSetupError(fmt.Errorf("PingICMP6: %w", err))
		}

		p.setMulticastInterface(ctx, opLog, conn)
	}

	if observe {
		if err := conn.IPv6PacketConn().SetControlMessage(ipv6.FlagDst, true); err != nil {
			_ = conn.Close()

			return nil, probeSetupError(fmt.Errorf("Ping6 source metadata: %w", err))
		}
	}

	return conn, nil
}

func (p *V6Probe) readICMP6Reply(
	ctx context.Context,
	opLog *slog.Logger,
	conn *icmp.PacketConn,
	startTime time.Time,
	target netip.Addr,
	echoID int,
	seq int,
	observe bool,
) (PingProbeResult, error) {
	readBuf := make([]byte, icmpReadBufferBytes)

	for {
		select {
		case <-ctx.Done():
			ctxErr := ctx.Err()
			opLog.WarnContext(ctx, "v6probe: ctx cancelled waiting for reply", "err", ctxErr)

			return PingProbeResult{}, fmt.Errorf("PingICMP6: %w", ctxErr)
		default:
		}

		var bytesRead int
		var peer net.Addr
		var err error
		var control *ipv6.ControlMessage
		if observe {
			bytesRead, control, peer, err = conn.IPv6PacketConn().ReadFrom(readBuf)
		} else {
			bytesRead, peer, err = conn.ReadFrom(readBuf)
		}

		dur := time.Since(startTime)
		if err != nil {
			return PingProbeResult{}, classifyPingReadError(ctx, p.log, err)
		}

		if !matchesProbeReply6(readBuf[:bytesRead], echoID, seq) {
			continue
		}

		if observe && !peerMatchesTarget(peer, target) {
			continue
		}

		result := PingProbeResult{
			RoundTripTime: dur,
			Source:        netip.Addr{},
		}
		if observe && control != nil {
			result.Source, _ = netip.AddrFromSlice(control.Dst)
		}

		return result, nil
	}
}

func (p *V6Probe) bindProbeToDevice(
	ctx context.Context,
	conn *icmp.PacketConn,
) error {
	ipConn, ok := conn.IPv6PacketConn().PacketConn.(*net.IPConn)
	if !ok {
		err := fmt.Errorf("%w: %T", errUnexpectedPacketConnType, conn.IPv6PacketConn().PacketConn)
		p.log.WarnContext(ctx, "v6probe: bind to device failed", "iface", p.iface, "err", err)

		return err
	}

	syscallConn, err := ipConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("bind v6 probe: SyscallConn: %w", err)
	}

	var bindErr error
	controlErr := syscallConn.Control(func(fileDescriptor uintptr) {
		bindErr = unix.SetsockoptString(
			int(fileDescriptor),
			unix.SOL_SOCKET,
			unix.SO_BINDTODEVICE,
			p.iface,
		)
	})
	if controlErr != nil {
		return fmt.Errorf("bind v6 probe: access socket for %q: %w", p.iface, controlErr)
	}

	if bindErr != nil {
		return fmt.Errorf("bind v6 probe: setsockopt SO_BINDTODEVICE %q: %w", p.iface, bindErr)
	}

	return nil
}

func (p *V6Probe) setMulticastInterface(
	ctx context.Context,
	opLog *slog.Logger,
	conn *icmp.PacketConn,
) {
	netIface, err := net.InterfaceByName(p.iface)
	if err != nil {
		opLog.DebugContext(
			ctx,
			"v6probe: InterfaceByName failed (non-fatal)",
			"iface",
			p.iface,
			"err",
			err,
		)

		return
	}

	pktConn := ipv6.NewPacketConn(conn.IPv6PacketConn().PacketConn)
	if err := pktConn.SetMulticastInterface(netIface); err != nil {
		opLog.DebugContext(
			ctx,
			"v6probe: SetMulticastInterface failed (non-fatal)",
			"iface",
			p.iface,
			"err",
			err,
		)
	}
}

func httpGet(
	ctx context.Context,
	logger *slog.Logger,
	iface string,
	family string,
	url string,
	timeout time.Duration,
	readBody bool,
	operation string,
) (HTTPResult, error) {
	result, err := executeHTTPRequest(
		ctx,
		logger,
		HTTPProbeSpec{
			Interface: iface,
			Family:    family,
			Source:    netip.Addr{},
			URL:       url,
			Method:    http.MethodGet,
			Timeout:   timeout,
		},
		readBody,
		false,
	)
	if err != nil {
		logger.WarnContext(ctx, "HTTP probe failed", "operation", operation, "err", err)

		return HTTPResult{}, fmt.Errorf("%s: %w", operation, err)
	}

	return result.HTTPResult, nil
}

func executeHTTPRequest(
	ctx context.Context,
	logger *slog.Logger,
	spec HTTPProbeSpec,
	readBody bool,
	direct bool,
) (HTTPProbeResult, error) {
	network, err := httpNetwork(spec.Family)
	if err != nil {
		return HTTPProbeResult{}, probeSetupError(err)
	}

	var socketResult HTTPProbeResult
	var socketMutex sync.Mutex
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			socketMutex.Lock()
			defer socketMutex.Unlock()
			socketResult.Connected = true
			if address, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok {
				socketResult.Source = address.AddrPort().Addr().Unmap()
				socketResult.SourcePort = address.AddrPort().Port()
			}

			if address, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok {
				socketResult.Destination = address.AddrPort().Addr().Unmap()
				socketResult.DestinationPort = address.AddrPort().Port()
			}
		},
	}
	request, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(ctx, trace),
		spec.Method,
		spec.URL,
		nil,
	)
	if err != nil {
		return HTTPProbeResult{}, probeSetupError(fmt.Errorf("HTTP request: %w", err))
	}

	client, cleanup, err := buildHTTPProbeClient(logger, spec, network, direct)
	if err != nil {
		return HTTPProbeResult{}, err
	}
	defer cleanup()

	response, err := client.Do(request)
	socketMutex.Lock()
	result := socketResult
	socketMutex.Unlock()
	if err != nil {
		requestError := fmt.Errorf("HTTP %s: %w", spec.Method, err)
		if request.URL.Host == "" ||
			(request.URL.Scheme != "http" && request.URL.Scheme != "https") {
			return result, probeSetupError(requestError)
		}

		return result, requestError
	}

	defer func() { _ = response.Body.Close() }()

	result.StatusCode = response.StatusCode
	if !readBody {
		return result, nil
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, httpResponseMaxLen+1))
	if err != nil {
		slog.Warn("probe: read HTTP response body failed", "err", err)

		return result, fmt.Errorf("HTTP response body: %w", err)
	}

	if len(body) > httpResponseMaxLen {
		return result, errHTTPResponseBodyTooLarge
	}

	result.Body = strings.TrimSpace(string(body))

	return result, nil
}

func buildHTTPProbeClient(
	logger *slog.Logger,
	spec HTTPProbeSpec,
	network string,
	direct bool,
) (*http.Client, func(), error) {
	client := &http.Client{Timeout: spec.Timeout}
	if direct {
		client.CheckRedirect = func(
			_ *http.Request,
			_ []*http.Request,
		) error {
			return http.ErrUseLastResponse
		}
	}

	if spec.Interface == "" &&
		spec.Family == "" &&
		!spec.Source.IsValid() &&
		!direct {
		return client, func() {}, nil
	}

	dialer := &net.Dialer{}
	if spec.Interface != "" {
		dialer.Control = bindToDevice(spec.Interface, logger)
	}

	if spec.Source.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{
			IP:   spec.Source.AsSlice(),
			Zone: spec.Source.Zone(),
			Port: 0,
		}
	}

	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		setupErr := probeSetupError(
			fmt.Errorf("%w: %T", errUnexpectedHTTPTransport, http.DefaultTransport),
		)
		slog.Warn("probe: unexpected HTTP default transport", "err", setupErr)

		return nil, func() {}, fmt.Errorf("HTTP probe setup: %w", setupErr)
	}

	transport := defaultTransport.Clone()
	if direct {
		transport.Proxy = nil
		transport.DisableKeepAlives = true
	}

	transport.DialContext = func(
		dialContext context.Context,
		_ string,
		address string,
	) (net.Conn, error) {
		return dialHTTPProbe(dialContext, dialer, network, address)
	}
	client.Transport = transport

	return client, transport.CloseIdleConnections, nil
}

func httpNetwork(family string) (string, error) {
	switch httpAddressFamily(family) {
	case httpFamilyAny:
		return "tcp", nil
	case httpFamilyV4:
		return "tcp4", nil
	case httpFamilyV6:
		return "tcp6", nil
	default:
		slog.Warn("probe: unsupported HTTP address family", "family", family)

		return "", fmt.Errorf("%w: %q", errUnsupportedAddressFamily, family)
	}
}

func dnsProbe(
	ctx context.Context,
	spec DNSProbeSpec,
) (DNSProbeResult, error) {
	var result DNSProbeResult
	var resultMutex sync.Mutex
	lookupNetwork := "ip4"
	networkSuffix := "4"
	if spec.Family == string(httpFamilyV6) {
		lookupNetwork = "ip6"
		networkSuffix = "6"
	} else if spec.Family != string(httpFamilyV4) {
		slog.WarnContext(ctx, "probe: unsupported DNS family", "family", spec.Family)

		return result, fmt.Errorf("%w: %q", errUnsupportedDNSFamily, spec.Family)
	}

	server, err := netip.ParseAddrPort(spec.Server)
	if err != nil {
		return result, fmt.Errorf("DNS server: %w", err)
	}

	if server.Addr().Is4() != (networkSuffix == "4") {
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
		Dial: func(
			dialContext context.Context,
			network string,
			_ string,
		) (net.Conn, error) {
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
					"probe: dial DNS server failed",
					"server",
					server,
					"err",
					dialErr,
				)

				return nil, fmt.Errorf("dial configured DNS server: %w", dialErr)
			}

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

func bindToDevice(
	iface string,
	logger *slog.Logger,
) func(network string, address string, connection syscall.RawConn) error {
	return func(
		_ string,
		_ string,
		connection syscall.RawConn,
	) error {
		var bindError error
		controlError := connection.Control(func(fileDescriptor uintptr) {
			bindError = unix.SetsockoptString(
				int(fileDescriptor),
				unix.SOL_SOCKET,
				unix.SO_BINDTODEVICE,
				iface,
			)
		})
		if controlError != nil {
			logger.Warn(
				"probe: bindToDevice socket control failed",
				"iface",
				iface,
				"err",
				controlError,
			)

			return probeSetupError(
				fmt.Errorf("access socket for interface %q: %w", iface, controlError),
			)
		}

		if bindError != nil {
			logger.Warn("probe: bindToDevice setsockopt failed", "iface", iface, "err", bindError)

			return probeSetupError(fmt.Errorf("bind socket to interface %q: %w", iface, bindError))
		}

		return nil
	}
}

func newEchoRequest4(
	startTime time.Time,
) (icmp.Message, int, int) {
	echoID := os.Getpid() & icmpEchoIDMask
	sequence := int(startTime.UnixNano() & icmpEchoSeqMask)

	return icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   echoID,
			Seq:  sequence,
			Data: []byte("mwan-v4probe"),
		},
	}, echoID, sequence
}

func newEchoRequest6(
	startTime time.Time,
) (icmp.Message, int, int) {
	echoID := os.Getpid() & icmpEchoIDMask
	seq := int(startTime.UnixNano() & icmpEchoSeqMask)

	return icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Code: 0,
		Body: &icmp.Echo{
			ID:   echoID,
			Seq:  seq,
			Data: []byte("mwan-v6probe"),
		},
	}, echoID, seq
}

func matchesEchoReply4(
	message *icmp.Message,
	echoID int,
	sequence int,
) bool {
	if message.Type != ipv4.ICMPTypeEchoReply {
		return false
	}

	echo, ok := message.Body.(*icmp.Echo)
	if !ok {
		return false
	}

	return echo.ID == echoID && echo.Seq == sequence
}

func matchesProbeReply4(
	packet []byte,
	peer net.Addr,
	target netip.Addr,
	echoID int,
	sequence int,
) bool {
	message, err := icmp.ParseMessage(icmpV4Protocol, packet)

	return err == nil &&
		matchesEchoReply4(message, echoID, sequence) &&
		peerMatchesTarget(peer, target)
}

func matchesProbeReply6(
	packet []byte,
	echoID int,
	sequence int,
) bool {
	message, err := icmp.ParseMessage(icmpV6Protocol, packet)
	if err != nil || message.Type != ipv6.ICMPTypeEchoReply {
		return false
	}

	echo, ok := message.Body.(*icmp.Echo)

	return ok && echo.ID == echoID && echo.Seq == sequence
}

func peerMatchesTarget(
	peer net.Addr,
	target netip.Addr,
) bool {
	ipAddr, ok := peer.(*net.IPAddr)
	if !ok {
		return false
	}

	from, valid := netip.AddrFromSlice(ipAddr.IP)
	if !valid {
		return false
	}

	return from.Unmap() == target.Unmap()
}

func classifyPingReadError(
	ctx context.Context,
	logger *slog.Logger,
	err error,
) error {
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		if ctx.Err() != nil {
			logger.WarnContext(ctx, "ICMP observation canceled", "err", ctx.Err())

			return fmt.Errorf("ICMP observation: %w", ctx.Err())
		}

		return context.DeadlineExceeded
	}

	logger.WarnContext(ctx, "ICMP reply read failed", "err", err)

	return fmt.Errorf("ICMP reply read: %w", err)
}

func probeSetupError(cause error) error {
	if cause == nil {
		return nil
	}

	wrapped := netpolicy.NewProbeSetupError(cause)
	slog.Warn("probe: setup failed", "err", wrapped)

	return fmt.Errorf("probe setup: %w", wrapped)
}
