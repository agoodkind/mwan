package netif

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
	"golang.org/x/sys/unix"
)

const (
	icmpV4Protocol     = 1
	httpResponseMaxLen = 4 * 1024
)

type httpAddressFamily string

const (
	httpFamilyAny httpAddressFamily = ""
	httpFamilyV4  httpAddressFamily = "inet"
	httpFamilyV6  httpAddressFamily = "inet6"
)

var (
	errPing4TargetNotIPv4       = errors.New("Ping4 target is not IPv4")
	errUnexpectedHTTPTransport  = errors.New("HTTP default transport has unexpected type")
	errHTTPResponseBodyTooLarge = errors.New("HTTP response body exceeds 4 KiB")
	errUnsupportedAddressFamily = errors.New("unsupported address family")
)

// HTTPResult is the observed status and trimmed response body from HTTP
// probes.
type HTTPResult struct {
	StatusCode int
	Body       string
}

// Ping4 sends one interface-bound ICMPv4 Echo Request to target during WAN
// IPv4 health checks without invoking an external ping binary.
//
// It binds the raw socket to iface with SO_BINDTODEVICE when iface is
// non-empty and returns the round-trip duration or [context.DeadlineExceeded]
// on timeout.
//
// Example:
//
//	Input:  ICMPv4 echo to 1.1.1.1 over enatt0 with 2s timeout
//	Output: measured round-trip duration returned when reply arrives.
func Ping4(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	return ping4(ctx, iface, target, timeout, realClock{})
}

func ping4(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
	probeClock clock,
) (time.Duration, error) {
	result, err := ping4Source(
		ctx,
		slog.Default(),
		iface,
		netip.Addr{},
		target,
		timeout,
		probeClock,
		false,
	)

	return result.RoundTripTime, err
}

// PingProbeResult includes the matched reply destination as the actual
// request source.
type PingProbeResult struct {
	RoundTripTime time.Duration
	Source        netip.Addr
}

// PingProbe sends an ICMPv4 or ICMPv6 echo probe bound to iface and optional
// source while capturing the kernel-selected source address from the reply.
//
// IPv4 targets run through raw ICMPv4 sockets and IPv6 targets run through
// V6Probe. Returns PingProbeResult with RTT and observed source address, or
// an error when socket setup fails or the probe times out.
//
// Example:
//
//	Input:  ICMP probe to 1.1.1.1 on enatt0 with unspecified source
//	Output: PingProbeResult reporting RTT and chosen egress IPv4 address.
func PingProbe(
	ctx context.Context,
	iface string,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
) (PingProbeResult, error) {
	if target.Is4() {
		return ping4Source(ctx, slog.Default(), iface, source, target, timeout, realClock{}, true)
	}

	return NewV6Probe(iface, slog.Default()).pingICMP6Source(ctx, source, target, timeout, true)
}

func ping4Source(
	ctx context.Context,
	logger *slog.Logger,
	iface string,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
	probeClock clock,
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
	log.DebugContext(ctx, "netif: Ping4 entry")

	if !target.Is4() {
		log.WarnContext(ctx, "netif: Ping4 target is not IPv4", "err", errPing4TargetNotIPv4)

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
		log.WarnContext(ctx, "netif: Ping4 ListenPacket failed", "err", err)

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

	startTime := probeClock.Now()
	message, echoID, sequence := newEchoRequest4(startTime)
	packet, err := message.Marshal(nil)
	if err != nil {
		log.WarnContext(ctx, "netif: Ping4 marshal echo failed", "err", err)

		return PingProbeResult{}, probeSetupError(fmt.Errorf("Ping4 marshal echo: %w", err))
	}

	deadline := startTime.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	if err := connection.SetReadDeadline(deadline); err != nil {
		log.WarnContext(ctx, "netif: Ping4 SetReadDeadline failed", "err", err)

		return PingProbeResult{}, probeSetupError(fmt.Errorf("Ping4 SetReadDeadline: %w", err))
	}

	destination := &net.IPAddr{IP: target.AsSlice()}
	if _, err := connection.WriteTo(packet, destination); err != nil {
		log.WarnContext(ctx, "netif: Ping4 WriteTo failed", "err", err)

		return PingProbeResult{}, fmt.Errorf("Ping4 WriteTo(%s): %w", target, err)
	}

	log.DebugContext(ctx, "netif: Ping4 echo sent", "id", echoID, "seq", sequence)

	return readPing4Reply(
		ctx,
		logger,
		log,
		connection,
		packetConnection,
		probeClock,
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
	probeClock clock,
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
			log.WarnContext(ctx, "netif: Ping4 context cancelled", "err", ctx.Err())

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

		roundTripTime := probeClock.Now().Sub(startTime)
		if readError != nil {
			return PingProbeResult{}, classifyPingReadError(ctx, logger, readError)
		}

		// Require the reply to come from the target. Two concurrent probes
		// from this process can collide on id and the 15-bit sequence, so the
		// peer address is what keeps one probe from accepting another's reply.
		if !matchesProbeReply4(readBuffer[:bytesRead], peer, target, echoID, sequence) {
			continue
		}

		log.DebugContext(
			ctx,
			"netif: Ping4 echo reply received",
			"from",
			peer.String(),
			"rtt_ms",
			roundTripTime.Milliseconds(),
		)
		result := PingProbeResult{RoundTripTime: roundTripTime, Source: netip.Addr{}}
		if observe && control != nil {
			result.Source, _ = netip.AddrFromSlice(control.Dst)
		}

		return result, nil
	}
}

// Ping6 sends an interface-bound ICMPv6 echo probe to target through V6Probe
// during WAN IPv6 health checks.
//
// It returns the round-trip time on reply or [context.DeadlineExceeded] on
// timeout.
//
// Example:
//
//	Input:  ICMPv6 echo to 2606:4700:4700::1111 over enatt0 with 2s timeout
//	Output: measured IPv6 round-trip duration independent of IPv4 state.
func Ping6(
	ctx context.Context,
	iface string,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	return NewV6Probe(iface, slog.Default()).PingICMP6(ctx, target, timeout)
}

// HTTPCheck6 sends an IPv6-only HTTP GET request bound to iface during WAN
// IPv6 health checks and returns the HTTP status code.
//
// The response body is discarded so large pages do not trip the 4 KiB
// diagnostic body cap.
//
// Example:
//
//	Input:  HTTPS GET to connectivitycheck.gstatic.com/generate_204 on enatt0
//	Output: HTTP status 204 confirming IPv6 transit and DNS resolution.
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

// HTTPCheck4 sends an IPv4-only HTTP GET request bound to iface during WAN
// IPv4 health checks and returns the HTTP status code.
//
// The response body is discarded so large pages do not trip the 4 KiB
// diagnostic body cap.
//
// Example:
//
//	Input:  HTTPS GET to connectivitycheck.gstatic.com/generate_204 on enatt0
//	Output: HTTP status 204 confirming IPv4 transit is working.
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

// HTTPProbeSpec configures a direct request and its socket binding.
type HTTPProbeSpec struct {
	Interface string
	Family    string
	Source    netip.Addr
	URL       string
	Method    string
	Timeout   time.Duration
}

// HTTPProbeResult includes the actual connected socket addresses.
type HTTPProbeResult struct {
	HTTPResult

	Source          netip.Addr
	Destination     netip.Addr
	SourcePort      uint16
	DestinationPort uint16
	Connected       bool
}

// DialProbe opens a source-bound and interface-bound TCP connection for
// connectivity diagnostics in the health and verification suites.
//
// Family selects "inet" (tcp4), "inet6" (tcp6), or "" (dual-stack tcp).
// Callers own closing the returned connection.
//
// Example:
//
//	Input:  TCP dial to 198.51.100.10:443 bound to enatt0
//	Output: DialProbeResult with local source address and remote endpoint.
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
		dialer.LocalAddr = &net.TCPAddr{IP: source.AsSlice(), Zone: source.Zone(), Port: 0}
	}

	connection, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		slog.WarnContext(ctx, "TCP observation dial failed", "iface", iface, "err", err)

		return nil, fmt.Errorf("TCP observation dial: %w", err)
	}

	return connection, nil
}

// HTTPProbe executes a direct, non-redirecting HTTP probe bound to
// spec.Interface and spec.Source while recording local and remote endpoints.
//
// Proxies and keep-alives are disabled so every probe opens a fresh socket.
// Response bodies larger than 4 KiB return errHTTPResponseBodyTooLarge.
//
// Example:
//
//	Input:  HTTP GET to http://198.51.100.20/ip bound to enatt0
//	Output: HTTPProbeResult with status code, trimmed body, and source port.
func HTTPProbe(ctx context.Context, spec HTTPProbeSpec) (HTTPProbeResult, error) {
	return httpRequest(ctx, slog.Default(), spec, true, true)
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
	result, err := httpRequest(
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

func httpRequest(
	ctx context.Context,
	logger *slog.Logger,
	spec HTTPProbeSpec,
	readBody bool,
	direct bool,
) (HTTPProbeResult, error) {
	observed, err := executeHTTPRequest(ctx, logger, spec, readBody, direct)
	if err != nil {
		logger.WarnContext(ctx, "HTTP request failed", "method", spec.Method, "err", err)
	}

	return observed, err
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
		if request.URL.Host == "" || request.URL.Scheme != "http" && request.URL.Scheme != "https" {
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
		slog.Warn("HTTP probe response body read failed", "err", err)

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
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	}

	if spec.Interface == "" && spec.Family == "" && !spec.Source.IsValid() && !direct {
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
		return nil, func() {}, probeSetupError(
			fmt.Errorf("%w: %T", errUnexpectedHTTPTransport, http.DefaultTransport),
		)
	}

	transport := defaultTransport.Clone()
	if direct {
		transport.Proxy = nil
		transport.DisableKeepAlives = true
	}

	transport.DialContext = func(dialContext context.Context, _ string, address string) (
		net.Conn,
		error,
	) {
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
		slog.Warn(
			"unsupported HTTP probe address family",
			"family",
			family,
			"err",
			errUnsupportedAddressFamily,
		)

		return "", fmt.Errorf("%w: %q", errUnsupportedAddressFamily, family)
	}
}

func bindToDevice(
	iface string,
	logger *slog.Logger,
) func(network string, address string, connection syscall.RawConn) error {
	return func(_ string, _ string, connection syscall.RawConn) error {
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
				"netif: bindToDevice socket control failed",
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
			logger.Warn("netif: bindToDevice setsockopt failed", "iface", iface, "err", bindError)

			return probeSetupError(fmt.Errorf("bind socket to interface %q: %w", iface, bindError))
		}

		return nil
	}
}

func newEchoRequest4(startTime time.Time) (icmp.Message, int, int) {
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

func matchesEchoReply4(message *icmp.Message, echoID int, sequence int) bool {
	if message.Type != ipv4.ICMPTypeEchoReply {
		return false
	}

	echo, ok := message.Body.(*icmp.Echo)
	if !ok {
		return false
	}

	return echo.ID == echoID && echo.Seq == sequence
}

// peerMatchesTarget reports whether the reply's source address is the target
// we pinged. ReadFrom on an ip4:icmp socket yields a [net.IPAddr], so
// compare the address bytes; an unexpected peer type is treated as no match.
func peerMatchesTarget(peer net.Addr, target netip.Addr) bool {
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

func classifyPingReadError(ctx context.Context, logger *slog.Logger, err error) error {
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

func matchesProbeReply4(packet []byte, peer net.Addr, target netip.Addr, id, sequence int) bool {
	message, err := icmp.ParseMessage(icmpV4Protocol, packet)

	return err == nil && matchesEchoReply4(message, id, sequence) && peerMatchesTarget(peer, target)
}
