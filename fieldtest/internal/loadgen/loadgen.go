// Package loadgen sends and receives numbered UDP
// packets for stream.Stream values using unconnected
// net.PacketConn sockets, reading real source and
// destination addresses and TTL or Hop Limit from
// kernel control messages with zero knowledge of NAT.
//
// Example:
//
//	Starting ipv4-out and ipv4-reply shares one
//	unconnected UDP socket per namespace endpoint and
//	binds ipv4-reply's destination to the first source
//	address and port observed by ipv4-out.
package loadgen

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"goodkind.io/mwan/fieldtest/internal/stream"
)

const (
	packetHeaderBytes = 16
	defaultPayloadLen = 64
	defaultPacketGap  = 2 * time.Millisecond
	readDeadlineStep  = 25 * time.Millisecond
	udpNetworkV4      = "udp4"
	udpNetworkV6      = "udp6"
	seqOffsetEnd      = 8
	timestampEnd      = 16
)

var (
	// ErrInvalidConfig reports missing stream addresses,
	// invalid rate settings, or unknown ReplyTo peers.
	ErrInvalidConfig = errors.New("invalid loadgen config")
	// ErrInvalidPayload reports a buffer smaller than
	// the 16-byte numbered UDP header.
	ErrInvalidPayload = errors.New("payload buffer smaller than header")
)

// Families selects which IP address families a
// traffic run uses.
type Families uint8

const (
	// IPv4Only sends IPv4 UDP packets only.
	IPv4Only Families = 1 << iota
	// IPv6Only sends IPv6 UDP packets only.
	IPv6Only
	// BothFamilies sends both IPv4 and IPv6 UDP
	// packets.
	BothFamilies = IPv4Only | IPv6Only
)

// Directions selects which directions a traffic
// run uses.
type Directions uint8

const (
	// ISPToRouter sends from ISP toward router.
	ISPToRouter Directions = 1 << iota
	// RouterToISP sends from router toward ISP.
	RouterToISP
	// BothDirections sends in both directions.
	BothDirections = ISPToRouter | RouterToISP
)

// ListenFunc opens an unconnected net.PacketConn
// inside nsName bound to network and addr.
type ListenFunc func(
	ctx context.Context,
	nsName string,
	network string,
	addr string,
) (net.PacketConn, error)

type socketKey struct {
	ns      string
	network string
	addr    string
}

type sharedSocket struct {
	raw     net.PacketConn
	v4      *ipv4.PacketConn
	v6      *ipv6.PacketConn
	isV6    bool
	dstPort uint16
	sendMu  sync.Mutex
}

// Traffic owns running numbered UDP streams and
// records exact sent, received, lost, and observed
// packet header data.
type Traffic struct {
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	runners []*streamRunner
	sockets []*sharedSocket
}

type streamRunner struct {
	spec          stream.Stream
	sendSock      *sharedSocket
	recvSock      *sharedSocket
	replyPeer     *streamRunner
	sent          atomic.Uint64
	received      atomic.Uint64
	outOfOrder    atomic.Uint64
	duplicates    atomic.Uint64
	mu            sync.Mutex
	sendErr       string
	recvErr       string
	maxSeqSeen    uint64
	observedSet   map[stream.Packet]struct{}
	observedOrder []stream.Packet
	firstPeer     chan netip.AddrPort
	firstPeerOnce sync.Once
}

// Start opens unconnected UDP sockets, reuses one
// socket per (namespace, local IP:port), enables
// TTL/HopLimit and Dst control messages, and launches
// all requested streams.
//
// Callstack: harness > [loadgen]
//
// Called by:
//
//	SingleISP.SendNumberedUDP (harness/harness.go)
//	sendPreflightPackets (harness/executor.go)
//	unit tests (loadgen_test.go)
//
// What it does:
//  1. Validates every Stream and resolves ReplyTo
//     peer references.
//  2. Opens unconnected net.PacketConn sockets,
//     reusing a single socket when two streams share
//     the same (namespace, local IP:port).
//  3. Enables IPv4 FlagTTL|FlagDst or IPv6
//     FlagHopLimit|FlagDst on every receiver socket.
//  4. Starts receiver and sender goroutines.
//
// Example:
//
//	Starting ipv4-out and ipv4-reply reuses one UDP
//	socket on probe and one UDP socket on isp.
func Start(
	ctx context.Context,
	streams []stream.Stream,
	listen ListenFunc,
) (*Traffic, error) {
	if len(streams) == 0 {
		slog.Error("loadgen received empty stream list", "err", ErrInvalidConfig)

		return nil, fmt.Errorf("%w: empty streams", ErrInvalidConfig)
	}

	if listen == nil {
		slog.Error("loadgen received nil listen func", "err", ErrInvalidConfig)

		return nil, fmt.Errorf("%w: listen func is required", ErrInvalidConfig)
	}

	runCtx, cancel := context.WithCancel(ctx)
	pool := make(map[socketKey]*sharedSocket)
	traffic := &Traffic{
		cancel:  cancel,
		wg:      sync.WaitGroup{},
		mu:      sync.Mutex{},
		runners: make([]*streamRunner, 0, len(streams)),
		sockets: nil,
	}

	byName := make(map[string]*streamRunner, len(streams))
	for _, item := range streams {
		runner, err := buildStreamRunner(runCtx, item, listen, pool, &traffic.sockets)
		if err != nil {
			cancel()
			traffic.closeSockets()
			slog.Error("open loadgen stream failed", "stream", item.Name, "err", err)

			return nil, fmt.Errorf("open stream %s: %w", item.Name, err)
		}

		traffic.runners = append(traffic.runners, runner)
		byName[item.Name] = runner
	}

	for _, runner := range traffic.runners {
		if runner.spec.ReplyTo == "" {
			continue
		}

		peer, ok := byName[runner.spec.ReplyTo]
		if !ok {
			cancel()
			traffic.closeSockets()
			slog.Error(
				"unknown reply_to peer stream",
				"stream",
				runner.spec.Name,
				"reply_to",
				runner.spec.ReplyTo,
				"err",
				ErrInvalidConfig,
			)

			return nil, fmt.Errorf(
				"%w: stream %s reply_to %q not found",
				ErrInvalidConfig,
				runner.spec.Name,
				runner.spec.ReplyTo,
			)
		}

		runner.replyPeer = peer
	}

	for _, runner := range traffic.runners {
		traffic.startRunnerGoroutines(runCtx, runner)
	}

	return traffic, nil
}

func buildStreamRunner(
	ctx context.Context,
	spec stream.Stream,
	listen ListenFunc,
	pool map[socketKey]*sharedSocket,
	allSockets *[]*sharedSocket,
) (*streamRunner, error) {
	if !spec.Packet.SrcAddr.IsValid() || !spec.Expected.DstAddr.IsValid() {
		slog.Error(
			"stream missing src or expected dst addr",
			"stream",
			spec.Name,
			"err",
			ErrInvalidConfig,
		)

		return nil, fmt.Errorf("%w: missing src or expected dst addr", ErrInvalidConfig)
	}

	if spec.ReplyTo == "" && !spec.Packet.DstAddr.IsValid() {
		slog.Error("stream missing packet dst addr", "stream", spec.Name, "err", ErrInvalidConfig)

		return nil, fmt.Errorf("%w: missing packet dst addr", ErrInvalidConfig)
	}

	if spec.Rate < 0 {
		slog.Error(
			"stream has negative rate",
			"stream",
			spec.Name,
			"rate",
			spec.Rate,
			"err",
			ErrInvalidConfig,
		)

		return nil, fmt.Errorf("%w: negative rate %d", ErrInvalidConfig, spec.Rate)
	}

	isV6 := spec.Packet.SrcAddr.Is6()
	network := udpNetworkV4
	if isV6 {
		network = udpNetworkV6
	}

	recvSock, err := acquireSocket(
		ctx,
		listen,
		pool,
		allSockets,
		spec.RecvNS,
		network,
		spec.Expected.DstAddr,
		spec.Expected.DstPort,
		isV6,
		true,
	)
	if err != nil {
		return nil, fmt.Errorf("open receiver socket: %w", err)
	}

	if spec.Packet.DstPort == 0 && spec.ReplyTo == "" {
		spec.Packet.DstPort = recvSock.dstPort
	}

	sendSock, err := acquireSocket(
		ctx,
		listen,
		pool,
		allSockets,
		spec.SendNS,
		network,
		spec.Packet.SrcAddr,
		spec.Packet.SrcPort,
		isV6,
		false,
	)
	if err != nil {
		return nil, fmt.Errorf("open sender socket: %w", err)
	}

	return &streamRunner{
		spec:          spec,
		sendSock:      sendSock,
		recvSock:      recvSock,
		replyPeer:     nil,
		sent:          atomic.Uint64{},
		received:      atomic.Uint64{},
		outOfOrder:    atomic.Uint64{},
		duplicates:    atomic.Uint64{},
		mu:            sync.Mutex{},
		sendErr:       "",
		recvErr:       "",
		maxSeqSeen:    0,
		observedSet:   make(map[stream.Packet]struct{}),
		observedOrder: nil,
		firstPeer:     make(chan netip.AddrPort, 1),
		firstPeerOnce: sync.Once{},
	}, nil
}

func acquireSocket(
	ctx context.Context,
	listen ListenFunc,
	pool map[socketKey]*sharedSocket,
	allSockets *[]*sharedSocket,
	nsName string,
	network string,
	localIP netip.Addr,
	localPort uint16,
	isV6 bool,
	enableCtrl bool,
) (*sharedSocket, error) {
	bindAddr := net.JoinHostPort(localIP.String(), strconv.Itoa(int(localPort)))
	key := socketKey{ns: nsName, network: network, addr: bindAddr}

	if localPort > 0 {
		if existing, ok := pool[key]; ok {
			if enableCtrl {
				if err := enableControlMessages(existing); err != nil {
					return nil, err
				}
			}

			return existing, nil
		}
	}

	raw, err := listen(ctx, nsName, network, bindAddr)
	if err != nil {
		return nil, err
	}

	boundPort, err := extractBoundPort(raw.LocalAddr())
	if err != nil {
		_ = raw.Close()

		return nil, err
	}

	sock := &sharedSocket{
		raw:     raw,
		v4:      nil,
		v6:      nil,
		isV6:    isV6,
		dstPort: boundPort,
		sendMu:  sync.Mutex{},
	}
	if isV6 {
		sock.v6 = ipv6.NewPacketConn(raw)
	} else {
		sock.v4 = ipv4.NewPacketConn(raw)
	}

	if enableCtrl {
		if err := enableControlMessages(sock); err != nil {
			_ = raw.Close()

			return nil, err
		}
	}

	*allSockets = append(*allSockets, sock)
	if localPort > 0 {
		pool[key] = sock
	}

	return sock, nil
}

func enableControlMessages(sock *sharedSocket) error {
	if sock.isV6 {
		if err := sock.v6.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagDst, true); err != nil {
			slog.Error("enable ipv6 control messages failed", "err", err)

			return fmt.Errorf("enable ipv6 control messages: %w", err)
		}

		return nil
	}

	if err := sock.v4.SetControlMessage(ipv4.FlagTTL|ipv4.FlagDst, true); err != nil {
		slog.Error("enable ipv4 control messages failed", "err", err)

		return fmt.Errorf("enable ipv4 control messages: %w", err)
	}

	return nil
}

func extractBoundPort(addr net.Addr) (uint16, error) {
	if addr == nil {
		slog.Error("bound socket has nil local addr", "err", ErrInvalidConfig)

		return 0, fmt.Errorf("%w: nil local addr", ErrInvalidConfig)
	}

	_, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		slog.Error("split bound socket addr failed", "addr", addr.String(), "err", err)

		return 0, fmt.Errorf("split bound addr %s: %w", addr.String(), err)
	}

	parsed, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		slog.Error("parse bound socket port failed", "port", portText, "err", err)

		return 0, fmt.Errorf("parse bound port %s: %w", portText, err)
	}

	return uint16(parsed), nil
}

func (traffic *Traffic) startRunnerGoroutines(ctx context.Context, runner *streamRunner) {
	traffic.wg.Add(1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error(
					"loadgen receiver panicked",
					"stream",
					runner.spec.Name,
					"err",
					fmt.Errorf("%w: %v", ErrInvalidConfig, recovered),
				)
			}
		}()
		defer traffic.wg.Done()
		runner.runReceiver(ctx)
	}()

	traffic.wg.Add(1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error(
					"loadgen sender panicked",
					"stream",
					runner.spec.Name,
					"err",
					fmt.Errorf("%w: %v", ErrInvalidConfig, recovered),
				)
			}
		}()
		defer traffic.wg.Done()
		runner.runSender(ctx)
	}()
}

// Stop cancels all senders, waits for receivers to
// drain, and closes all sockets.
//
// Callstack: test > [loadgen]
//
// What it does:
//  1. Cancels the traffic context so senders stop.
//  2. Waits for all goroutines and closes sockets.
//
// Example:
//
//	Calling Stop freezes final sent, received, and
//	observed packet header snapshots.
func (traffic *Traffic) Stop() {
	if traffic == nil {
		return
	}

	traffic.cancel()
	traffic.wg.Wait()
	traffic.closeSockets()
}

// Wait blocks until all finite streams finish or ctx
// expires.
//
// Callstack: harness > [loadgen]
//
// What it does:
//  1. Waits for all sender and receiver goroutines.
//  2. Calls Stop and returns ctx.Err() on timeout.
//
// Example:
//
//	Preflight sends 100 packets per stream and calls
//	Wait with a bounded context deadline.
func (traffic *Traffic) Wait(ctx context.Context) error {
	done := make(chan struct{})

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error(
					"loadgen waiter panicked",
					"err",
					fmt.Errorf("%w: %v", ErrInvalidConfig, recovered),
				)
			}
		}()
		traffic.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		traffic.closeSockets()

		return nil
	case <-ctx.Done():
		traffic.Stop()
		slog.Error("loadgen wait timed out", "err", ctx.Err())

		return fmt.Errorf("wait for loadgen traffic: %w", ctx.Err())
	}
}

// Snapshot returns exact sent, received, lost, and
// observed packet header tuples across all streams.
//
// Callstack: stream > [loadgen]
//
// What it does:
//  1. Aggregates per-stream counters and distinct
//     observed stream.Packet tuples.
//  2. Sets HasData false when zero packets were sent.
//
// Example:
//
//	When 100 packets are sent and 95 arrive, Snapshot
//	reports Sent=100, Received=95, Lost=5.
func (traffic *Traffic) Snapshot() stream.Snapshot {
	if traffic == nil {
		return stream.Snapshot{
			Streams:  nil,
			Sent:     0,
			Received: 0,
			Lost:     0,
			HasData:  false,
		}
	}

	traffic.mu.Lock()
	defer traffic.mu.Unlock()

	snap := stream.Snapshot{
		Streams:  make([]stream.Stats, 0, len(traffic.runners)),
		Sent:     0,
		Received: 0,
		Lost:     0,
		HasData:  false,
	}

	for _, runner := range traffic.runners {
		stats := runner.stats()
		snap.Streams = append(snap.Streams, stats)
		snap.Sent += stats.Sent
		snap.Received += stats.Received
		snap.Lost += stats.Lost
	}

	snap.HasData = snap.Sent > 0

	return snap
}

func (traffic *Traffic) closeSockets() {
	traffic.mu.Lock()
	defer traffic.mu.Unlock()

	for _, sock := range traffic.sockets {
		if sock != nil && sock.raw != nil {
			_ = sock.raw.Close()
		}
	}
}

func (runner *streamRunner) stats() stream.Stats {
	sent := runner.sent.Load()
	received := runner.received.Load()
	var lost uint64
	if sent > received {
		lost = sent - received
	}

	runner.mu.Lock()
	sendErr := runner.sendErr
	recvErr := runner.recvErr
	observed := make([]stream.Packet, len(runner.observedOrder))
	copy(observed, runner.observedOrder)
	runner.mu.Unlock()

	return stream.Stats{
		Name:       runner.spec.Name,
		Expected:   runner.spec.Expected,
		Sent:       sent,
		Received:   received,
		Lost:       lost,
		OutOfOrder: runner.outOfOrder.Load(),
		Duplicates: runner.duplicates.Load(),
		Observed:   observed,
		SenderErr:  sendErr,
		RecvErr:    recvErr,
	}
}

func (runner *streamRunner) packetInterval() time.Duration {
	if runner.spec.Rate > 0 {
		return time.Second / time.Duration(runner.spec.Rate)
	}

	return defaultPacketGap
}

func (runner *streamRunner) resolveSendTarget(ctx context.Context) (*net.UDPAddr, bool) {
	if runner.replyPeer != nil {
		select {
		case <-ctx.Done():
			return nil, false
		case peer := <-runner.replyPeer.firstPeer:
			return net.UDPAddrFromAddrPort(peer), true
		}
	}

	ap := netip.AddrPortFrom(runner.spec.Packet.DstAddr, runner.spec.Packet.DstPort)

	return net.UDPAddrFromAddrPort(ap), true
}

func (runner *streamRunner) runSender(ctx context.Context) {
	dstAddr, ok := runner.resolveSendTarget(ctx)
	if !ok {
		return
	}

	if err := runner.configureSendTTL(); err != nil {
		runner.recordSendErr(err)

		return
	}

	buf := make([]byte, defaultPayloadLen)
	ticker := time.NewTicker(runner.packetInterval())
	defer ticker.Stop()

	var seq uint64
	for {
		if runner.spec.Limit > 0 && seq >= runner.spec.Limit {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			seq++
			encodePacket(buf, seq, uint64(time.Now().UnixNano()))

			if err := runner.writePacket(buf, dstAddr); err != nil {
				if ctx.Err() == nil {
					runner.recordSendErr(err)
				}

				return
			}

			runner.sent.Add(1)
		}
	}
}

func (runner *streamRunner) configureSendTTL() error {
	ttl := runner.spec.Packet.TTL
	if ttl <= 0 {
		return nil
	}

	runner.sendSock.sendMu.Lock()
	defer runner.sendSock.sendMu.Unlock()

	if runner.sendSock.isV6 {
		if err := runner.sendSock.v6.SetHopLimit(ttl); err != nil {
			slog.Error("set ipv6 hop limit failed", "ttl", ttl, "err", err)

			return fmt.Errorf("set ipv6 hop limit %d: %w", ttl, err)
		}

		return nil
	}

	if err := runner.sendSock.v4.SetTTL(ttl); err != nil {
		slog.Error("set ipv4 ttl failed", "ttl", ttl, "err", err)

		return fmt.Errorf("set ipv4 ttl %d: %w", ttl, err)
	}

	return nil
}

func (runner *streamRunner) writePacket(buf []byte, dst *net.UDPAddr) error {
	runner.sendSock.sendMu.Lock()
	defer runner.sendSock.sendMu.Unlock()

	if runner.sendSock.isV6 {
		if _, err := runner.sendSock.v6.WriteTo(buf, nil, dst); err != nil {
			slog.Error("write ipv6 packet failed", "dst", dst.String(), "err", err)

			return fmt.Errorf("write ipv6 packet: %w", err)
		}

		return nil
	}

	if _, err := runner.sendSock.v4.WriteTo(buf, nil, dst); err != nil {
		slog.Error("write ipv4 packet failed", "dst", dst.String(), "err", err)

		return fmt.Errorf("write ipv4 packet: %w", err)
	}

	return nil
}

func (runner *streamRunner) runReceiver(ctx context.Context) {
	buf := make([]byte, defaultPayloadLen)
	var seen map[uint64]struct{}
	if runner.spec.Limit > 0 {
		seen = make(map[uint64]struct{}, runner.spec.Limit)
	} else {
		seen = make(map[uint64]struct{})
	}

	for {
		if runner.spec.Limit > 0 && runner.received.Load() >= runner.spec.Limit {
			return
		}

		if err := runner.recvSock.raw.SetReadDeadline(
			time.Now().Add(readDeadlineStep),
		); err != nil {
			runner.recordRecvErr(err)

			return
		}

		bytesRead, observed, err := runner.readPacket(buf)
		if err != nil {
			if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
				if ctx.Err() != nil {
					return
				}

				continue
			}

			if ctx.Err() == nil {
				runner.recordRecvErr(err)
			}

			return
		}

		if bytesRead < packetHeaderBytes {
			continue
		}

		runner.recordObserved(observed)

		seq := decodeSeq(buf[:bytesRead])
		if _, dup := seen[seq]; dup {
			runner.duplicates.Add(1)

			continue
		}

		seen[seq] = struct{}{}
		if seq < runner.maxSeqSeen {
			runner.outOfOrder.Add(1)
		} else {
			runner.maxSeqSeen = seq
		}

		runner.received.Add(1)
	}
}

func (runner *streamRunner) readPacket(buf []byte) (int, stream.Packet, error) {
	if runner.recvSock.isV6 {
		bytesRead, cm, src, err := runner.recvSock.v6.ReadFrom(buf)
		if err != nil {
			return 0, stream.Packet{}, err
		}

		var dstAddr netip.Addr
		var ttl int
		if cm != nil {
			dstAddr, _ = netip.AddrFromSlice(cm.Dst)
			ttl = cm.HopLimit
		}

		return bytesRead, buildObservedPacket(src, dstAddr, runner.recvSock.dstPort, ttl), nil
	}

	bytesRead, cm, src, err := runner.recvSock.v4.ReadFrom(buf)
	if err != nil {
		return 0, stream.Packet{}, err
	}

	var dstAddr netip.Addr
	var ttl int
	if cm != nil {
		dstAddr, _ = netip.AddrFromSlice(cm.Dst)
		ttl = cm.TTL
	}

	return bytesRead, buildObservedPacket(src, dstAddr, runner.recvSock.dstPort, ttl), nil
}

func buildObservedPacket(
	src net.Addr,
	dstAddr netip.Addr,
	dstPort uint16,
	ttl int,
) stream.Packet {
	var srcAddr netip.Addr
	var srcPort uint16
	if udpAddr, ok := src.(*net.UDPAddr); ok {
		ap := udpAddr.AddrPort()
		srcAddr = ap.Addr().Unmap()
		srcPort = ap.Port()
	}

	return stream.Packet{
		SrcAddr: srcAddr,
		SrcPort: srcPort,
		DstAddr: dstAddr.Unmap(),
		DstPort: dstPort,
		TTL:     ttl,
	}
}

func (runner *streamRunner) recordObserved(pkt stream.Packet) {
	if pkt.SrcAddr.IsValid() {
		ap := netip.AddrPortFrom(pkt.SrcAddr, pkt.SrcPort)
		runner.firstPeerOnce.Do(func() {
			runner.firstPeer <- ap
		})
	}

	runner.mu.Lock()
	defer runner.mu.Unlock()

	if _, exists := runner.observedSet[pkt]; !exists {
		runner.observedSet[pkt] = struct{}{}
		runner.observedOrder = append(runner.observedOrder, pkt)
	}
}

func (runner *streamRunner) recordSendErr(err error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()

	if runner.sendErr == "" {
		runner.sendErr = err.Error()
	}
}

func (runner *streamRunner) recordRecvErr(err error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()

	if runner.recvErr == "" {
		runner.recvErr = err.Error()
	}
}

func encodePacket(buf []byte, seq uint64, timestampNS uint64) {
	binary.BigEndian.PutUint64(buf[:seqOffsetEnd], seq)
	binary.BigEndian.PutUint64(buf[seqOffsetEnd:timestampEnd], timestampNS)
}

func decodeSeq(buf []byte) uint64 {
	return binary.BigEndian.Uint64(buf[:seqOffsetEnd])
}
