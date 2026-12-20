package forwardingready

// Streaming readiness delivery sends newline-delimited JSON reports over a Unix
// domain socket. Connected clients receive the current report immediately,
// receive updates when status changes, and receive a final clean-stop report
// before the listener closes.
//
// Example:
//
//	server, err := forwardingready.NewServer(initial, time.Second)
//	stream, report, err := forwardingready.DialStream(ctx, socketPath, time.Second)
//	nextReport, err := stream.Next(ctx)

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	internalclock "goodkind.io/mwan/gateway/internal/clock"
)

const clientQueueCapacity = 16

type streamClient struct {
	conn        net.Conn
	queue       chan Report
	done        chan struct{}
	queueClosed bool
}

// Server publishes readiness reports to connected Unix socket clients.
type Server struct {
	mu       sync.Mutex
	timeout  time.Duration
	current  Report
	clients  map[*streamClient]struct{}
	listener net.Listener
	stopped  bool
	closed   bool
}

// NewServer creates a streaming readiness server initialized with initial.
//
// NewServer rejects non-positive timeouts before binding a socket so write
// deadlines stay bounded for connected clients.
//
//	server, err := forwardingready.NewServer(initial, time.Second)
//	if err != nil {
//		return err
//	}
//	_ = server
func NewServer(initial Report, timeout time.Duration) (*Server, error) {
	if timeout <= 0 {
		return nil, errNonPositiveTimeout
	}

	return &Server{
		mu:       sync.Mutex{},
		timeout:  timeout,
		current:  initial,
		clients:  make(map[*streamClient]struct{}),
		listener: nil,
		stopped:  false,
		closed:   false,
	}, nil
}

// Report returns the latest report stored in Server.
//
// Callers inspect the current readiness status without dialing the Unix socket.
//
//	report := server.Report()
//	ready := report.IPv4 == forwardingready.StatusReady
func (s *Server) Report() Report {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.current
}

// Publish updates the current report and sends it to every connected client.
//
// Publish ignores duplicate reports and reports arriving after clean stop or
// shutdown.
//
//	server.Publish(forwardingready.Report{
//		IPv4: forwardingready.StatusReady,
//		IPv6: forwardingready.StatusReady,
//	})
//	// Output: connected clients receive the updated report.
func (s *Server) Publish(report Report) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopped || s.closed || s.current == report {
		return
	}

	s.current = report
	for client := range s.clients {
		enqueueReportLocked(client, report)
	}
}

// PublishCleanStop sends a final stopped report with per-family retention
// flags to every connected client and waits until every client stream ends.
//
// The interface manager calls PublishCleanStop after module shutdown finishes
// so connected agents learn which address families stay in place before the
// readiness socket closes.
//
//	server.PublishCleanStop(true, true)
//	// Output: clients receive a stopped report with retention flags.
func (s *Server) PublishCleanStop(ipv4Stays, ipv6Stays bool) {
	s.mu.Lock()
	if s.stopped || s.closed {
		s.mu.Unlock()

		return
	}

	s.stopped = true
	finalReport := Report{
		IPv4:             StatusNotReady,
		IPv6:             StatusNotReady,
		Stopped:          true,
		IPv4StaysInPlace: ipv4Stays,
		IPv6StaysInPlace: ipv6Stays,
	}
	s.current = finalReport
	clients := slices.Collect(maps.Keys(s.clients))

	for _, client := range clients {
		enqueueReportLocked(client, finalReport)
		closeClientQueueLocked(client)
	}

	s.mu.Unlock()

	for _, client := range clients {
		<-client.done
	}
}

// Run listens on socketPath and streams readiness reports until ctx ends.
//
// Run replaces a stale socket file when no active listener answers on
// socketPath. Each accepted client receives the current report immediately and
// receives later reports published through Publish or PublishCleanStop.
//
//	server, err := forwardingready.NewServer(initial, time.Second)
//	if err != nil {
//		return err
//	}
//	return server.Run(ctx, "/run/mwan/forwarding-ready.sock")
func (s *Server) Run(ctx context.Context, socketPath string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("serve forwarding readiness: %w", err)
	}

	listener, err := listenUnixReplacingStale(ctx, socketPath, s.timeout)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = listener.Close()

		return nil
	}

	s.listener = listener
	s.mu.Unlock()

	defer s.closeAll()
	stop := context.AfterFunc(ctx, s.closeAll)
	defer stop()

	for {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil {
				return nil
			}

			slog.ErrorContext(ctx, "forwarding readiness accept failed", "error", acceptErr)

			return fmt.Errorf("accept forwarding readiness connection: %w", acceptErr)
		}

		s.registerClient(ctx, conn)
	}
}

func listenUnixReplacingStale(
	ctx context.Context,
	socketPath string,
	timeout time.Duration,
) (*net.UnixListener, error) {
	addr := &net.UnixAddr{Name: socketPath, Net: unixNetwork}
	listener, err := net.ListenUnix(unixNetwork, addr)
	if err != nil && errors.Is(err, syscall.EADDRINUSE) {
		if removeErr := removeStaleSocket(ctx, socketPath, timeout); removeErr != nil {
			slog.ErrorContext(
				ctx,
				"forwarding readiness socket unavailable",
				"path",
				socketPath,
				"error",
				removeErr,
			)

			return nil, fmt.Errorf("prepare forwarding readiness socket: %w", removeErr)
		}

		listener, err = net.ListenUnix(unixNetwork, addr)
	}

	if err != nil {
		slog.ErrorContext(
			ctx,
			"forwarding readiness listen failed",
			"path",
			socketPath,
			"error",
			err,
		)

		return nil, fmt.Errorf("listen on forwarding readiness socket: %w", err)
	}

	return listener, nil
}

func (s *Server) registerClient(ctx context.Context, conn net.Conn) {
	s.mu.Lock()
	if s.stopped || s.closed {
		s.mu.Unlock()
		_ = conn.Close()

		return
	}

	client := &streamClient{
		conn:        conn,
		queue:       make(chan Report, clientQueueCapacity),
		done:        make(chan struct{}),
		queueClosed: false,
	}
	client.queue <- s.current
	s.clients[client] = struct{}{}
	s.mu.Unlock()

	go func() {
		defer close(client.done)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "readiness writer panicked", "error", recovered)
			}
		}()

		s.serveClient(ctx, client)
	}()
}

func (s *Server) serveClient(ctx context.Context, client *streamClient) {
	defer func() {
		_ = client.conn.Close()
		s.removeClient(client)
	}()

	peerClosed := make(chan struct{})
	go func() {
		defer close(peerClosed)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "readiness reader panicked", "error", recovered)
			}
		}()

		_, _ = io.Copy(io.Discard, client.conn)
	}()

	for {
		select {
		case report, ok := <-client.queue:
			if !ok {
				return
			}

			if err := writeReportLine(ctx, client.conn, s.timeout, report); err != nil {
				return
			}
		case <-peerClosed:
			return
		}
	}
}

func (s *Server) removeClient(client *streamClient) {
	s.mu.Lock()
	delete(s.clients, client)
	s.mu.Unlock()
}

func (s *Server) closeAll() {
	s.mu.Lock()
	s.closed = true
	listener := s.listener
	s.listener = nil
	clients := slices.Collect(maps.Keys(s.clients))

	for _, client := range clients {
		closeClientQueueLocked(client)
	}

	s.mu.Unlock()

	if listener != nil {
		_ = listener.Close()
	}

	for _, client := range clients {
		<-client.done
	}
}

func enqueueReportLocked(client *streamClient, report Report) {
	if client.queueClosed {
		return
	}

	select {
	case client.queue <- report:
	default:
		select {
		case <-client.queue:
		default:
		}

		client.queue <- report
	}
}

func closeClientQueueLocked(client *streamClient) {
	if client.queueClosed {
		return
	}

	client.queueClosed = true
	close(client.queue)
}

func writeReportLine(
	ctx context.Context,
	conn net.Conn,
	timeout time.Duration,
	report Report,
) error {
	clock := internalclock.Real{}
	if err := conn.SetWriteDeadline(clock.Now().Add(timeout)); err != nil {
		slog.WarnContext(ctx, "set forwarding readiness write deadline failed", "error", err)

		return fmt.Errorf("set forwarding readiness write deadline: %w", err)
	}

	if err := json.NewEncoder(conn).Encode(report); err != nil {
		slog.DebugContext(ctx, "write forwarding readiness report failed", "error", err)

		return fmt.Errorf("write forwarding readiness report: %w", err)
	}

	return nil
}

// ReadReport dials socketPath, reads one report, and closes the connection.
//
// Callers use ReadReport for one-shot readiness checks such as gRPC route
// announcements without keeping a streaming socket open.
//
//	report, err := forwardingready.ReadReport(ctx, socketPath, time.Second)
//	if err != nil {
//		return err
//	}
//	ready := report.IPv4 == forwardingready.StatusReady
func ReadReport(ctx context.Context, socketPath string, timeout time.Duration) (Report, error) {
	stream, report, err := DialStream(ctx, socketPath, timeout)
	if err != nil {
		return Report{
			IPv4:             StatusNotDetermined,
			IPv6:             StatusNotDetermined,
			Stopped:          false,
			IPv4StaysInPlace: false,
			IPv6StaysInPlace: false,
		}, err
	}

	_ = stream.Close()

	return report, nil
}

// Stream reads readiness reports from a persistent Unix socket connection.
type Stream struct {
	conn    net.Conn
	decoder *json.Decoder
	stop    func() bool
}

// DialStream connects to socketPath, reads the initial report within timeout,
// and clears the read deadline for subsequent streaming updates.
//
// Callers use DialStream to keep one persistent Unix socket connection open
// across readiness transitions without timing out during idle periods.
//
//	stream, report, err := forwardingready.DialStream(ctx, socketPath, time.Second)
//	if err != nil {
//		return err
//	}
//	defer stream.Close()
//	_ = report
func DialStream(
	ctx context.Context,
	socketPath string,
	timeout time.Duration,
) (*Stream, Report, error) {
	empty := Report{
		IPv4:             StatusNotDetermined,
		IPv6:             StatusNotDetermined,
		Stopped:          false,
		IPv4StaysInPlace: false,
		IPv6StaysInPlace: false,
	}
	if err := ctx.Err(); err != nil {
		return nil, empty, fmt.Errorf("read forwarding readiness: %w", err)
	}

	if timeout <= 0 {
		err := errNonPositiveTimeout
		slog.ErrorContext(ctx, "forwarding readiness read cannot start", "error", err)

		return nil, empty, err
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, unixNetwork, socketPath)
	if err != nil {
		slog.DebugContext(ctx, "readiness dial failed", "path", socketPath, "error", err)

		return nil, empty, fmt.Errorf("dial forwarding readiness socket: %w", err)
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	clock := internalclock.Real{}
	deadline := clock.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}

	if err := conn.SetReadDeadline(deadline); err != nil {
		stop()
		_ = conn.Close()
		slog.ErrorContext(ctx, "set forwarding readiness read deadline failed", "error", err)

		return nil, empty, fmt.Errorf("set forwarding readiness read deadline: %w", err)
	}

	decoder := json.NewDecoder(conn)
	var report Report
	if err := decoder.Decode(&report); err != nil {
		stop()
		_ = conn.Close()
		slog.DebugContext(ctx, "decode forwarding readiness report failed", "error", err)

		return nil, empty, fmt.Errorf("decode forwarding readiness report: %w", err)
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		stop()
		_ = conn.Close()
		slog.ErrorContext(ctx, "clear forwarding readiness read deadline failed", "error", err)

		return nil, empty, fmt.Errorf("clear forwarding readiness read deadline: %w", err)
	}

	return &Stream{
		conn:    conn,
		decoder: decoder,
		stop:    stop,
	}, report, nil
}

// Next blocks until the server sends another report, closes the stream, or ctx
// ends.
//
// Connected agents call Next in a loop to receive readiness transitions and
// clean-stop reports without polling.
//
//	report, err := stream.Next(ctx)
//	if err != nil {
//		return err
//	}
//	_ = report
func (s *Stream) Next(ctx context.Context) (Report, error) {
	empty := Report{
		IPv4:             StatusNotDetermined,
		IPv6:             StatusNotDetermined,
		Stopped:          false,
		IPv4StaysInPlace: false,
		IPv6StaysInPlace: false,
	}
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "read next forwarding readiness report canceled", "error", err)

		return empty, fmt.Errorf("read next forwarding readiness report: %w", err)
	}

	var report Report
	if err := s.decoder.Decode(&report); err != nil {
		slog.WarnContext(ctx, "decode next forwarding readiness report failed", "error", err)

		return empty, fmt.Errorf("decode forwarding readiness report: %w", err)
	}

	return report, nil
}

// Close stops context cancellation tracking and closes the underlying socket.
//
// Callers defer Close after DialStream succeeds so idle connections do not
// leak file descriptors.
//
//	if err := stream.Close(); err != nil {
//		return err
//	}
func (s *Stream) Close() error {
	if s.stop != nil {
		s.stop()
	}

	if s.conn == nil {
		return nil
	}

	if err := s.conn.Close(); err != nil {
		slog.Warn("close forwarding readiness stream failed", "error", err)

		return fmt.Errorf("close forwarding readiness stream: %w", err)
	}

	return nil
}
