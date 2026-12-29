//go:build linux

package host

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	packetHeaderBytes      = 28
	ipv4OverheadBytes      = 28
	ipv6OverheadBytes      = 48
	socketsPerStream       = 2
	maxUDPBufferBytes      = 65535
	defaultFallbackRatePPS = 100
	drainWindow            = 250 * time.Millisecond
	networkUDP4            = "udp4"
	networkUDP6            = "udp6"
)

var errNotUDPConn = errors.New("packet connection is not UDPConn")

type streamSocket struct {
	conn     net.PacketConn
	p4       *ipv4.PacketConn
	p6       *ipv6.PacketConn
	isV6     bool
	observed atomic.Pointer[netip.AddrPort]
}

type streamCounters struct {
	sent        atomic.Uint64
	sendErrors  atomic.Uint64
	received    atomic.Uint64
	duplicates  atomic.Uint64
	wrongSrc    atomic.Uint64
	wrongDst    atomic.Uint64
	wrongTTL    atomic.Uint64
	portChanged atomic.Uint64
}

// RunStreams opens unconnected UDP sockets in
// each stream namespace, sends numbered DF
// packets sized for mtu, and verifies every
// received packet header.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runTrafficAndAction (internal/runner/engine.go)
//
// What it does:
//  1. Opens unconnected UDP sockets with
//     FlagDst and FlagTTL/FlagHopLimit enabled.
//  2. Signals ready, sends numbered packets at
//     each stream's RatePPS until stop closes.
//  3. Drains sockets for 250ms and returns
//     per-stream counts and header mismatches.
//
// Example:
//
//	Running four streams at 1000 PPS for 10s
//	reports sent, received, lost, and header
//	mismatch counts for each stream.
func (h *LinuxHost) RunStreams(
	ctx context.Context,
	streams []runner.Stream,
	mtu int,
	ready chan<- struct{},
	stop <-chan struct{},
) ([]runner.StreamReport, error) {
	runID, err := h.randomRunID()
	if err != nil {
		return nil, err
	}

	sockets, closeAll, err := h.openSockets(ctx, streams)
	if err != nil {
		return nil, err
	}
	defer closeAll()

	counts := make([]streamCounters, len(streams))
	recvDone := make(chan struct{})
	var recvWG sync.WaitGroup

	h.startReceivers(runID, streams, sockets, counts, recvDone, &recvWG)
	close(ready)

	startTime := time.Now()
	var sendWG sync.WaitGroup
	h.startSenders(ctx, runID, streams, mtu, sockets, counts, stop, &sendWG)

	stopProgress := h.startStreamProgress(startTime, counts)

	sendWG.Wait()
	stopProgress()
	drainTimer := time.NewTimer(drainWindow)
	<-drainTimer.C
	close(recvDone)
	closeAll()
	recvWG.Wait()

	return buildStreamReports(streams, counts), nil
}

func (h *LinuxHost) startReceivers(
	runID uint64,
	streams []runner.Stream,
	sockets map[string]*streamSocket,
	counts []streamCounters,
	recvDone <-chan struct{},
	recvWG *sync.WaitGroup,
) {
	var streamID uint32

	for idx, stream := range streams {
		sock := sockets[socketKey(stream.RecvNS, stream.Expected.Dst)]
		currentID := streamID
		streamID++

		recvWG.Add(1)
		go func(sID uint32, cfg runner.Stream, recvSock *streamSocket, cnt *streamCounters) {
			defer func() {
				if rec := recover(); rec != nil {
					h.logger.Error(
						"receiver panicked",
						"stream",
						cfg.Name,
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()
			defer recvWG.Done()
			h.readStreamLoop(runID, sID, cfg, recvSock, cnt, recvDone)
		}(
			currentID,
			stream,
			sock,
			&counts[idx],
		)
	}
}

func (h *LinuxHost) startSenders(
	ctx context.Context,
	runID uint64,
	streams []runner.Stream,
	mtu int,
	sockets map[string]*streamSocket,
	counts []streamCounters,
	stop <-chan struct{},
	sendWG *sync.WaitGroup,
) {
	var streamID uint32

	for idx, stream := range streams {
		sendSock := sockets[socketKey(stream.SendNS, stream.Packet.Src)]
		var replySource *streamSocket
		if stream.ReplyTo != "" {
			replySource = findReplySocket(streams, sockets, stream.ReplyTo)
		}

		currentID := streamID
		streamID++

		sendWG.Add(1)
		go func(
			sID uint32,
			cfg runner.Stream,
			sock *streamSocket,
			replySock *streamSocket,
			cnt *streamCounters,
		) {
			defer func() {
				if rec := recover(); rec != nil {
					h.logger.Error(
						"sender panicked",
						"stream",
						cfg.Name,
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()
			defer sendWG.Done()
			sendStreamLoop(ctx, runID, sID, cfg, mtu, sock, replySock, cnt, stop)
		}(
			currentID,
			stream,
			sendSock,
			replySource,
			&counts[idx],
		)
	}
}

func buildStreamReports(
	streams []runner.Stream,
	counts []streamCounters,
) []runner.StreamReport {
	reports := make([]runner.StreamReport, len(streams))
	for idx, stream := range streams {
		sent := counts[idx].sent.Load()
		recvd := counts[idx].received.Load()
		lost := uint64(0)
		if sent > recvd {
			lost = sent - recvd
		}

		reports[idx] = runner.StreamReport{
			Name:        stream.Name,
			Sent:        sent,
			SendErrors:  counts[idx].sendErrors.Load(),
			Received:    recvd,
			Duplicates:  counts[idx].duplicates.Load(),
			Lost:        lost,
			WrongSrc:    counts[idx].wrongSrc.Load(),
			WrongDst:    counts[idx].wrongDst.Load(),
			WrongTTL:    counts[idx].wrongTTL.Load(),
			PortChanged: counts[idx].portChanged.Load(),
		}
	}

	return reports
}

func (h *LinuxHost) openSockets(
	ctx context.Context,
	streams []runner.Stream,
) (map[string]*streamSocket, func(), error) {
	sockets := make(map[string]*streamSocket)
	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			for _, sock := range sockets {
				_ = sock.conn.Close()
			}
		})
	}

	type socketSpec struct {
		ns   string
		addr netip.AddrPort
		ttl  int
		dscp uint8
	}

	need := make([]socketSpec, 0, len(streams)*socketsPerStream)
	for _, stream := range streams {
		need = append(
			need,
			socketSpec{
				ns:   stream.SendNS,
				addr: stream.Packet.Src,
				ttl:  stream.Packet.TTL,
				dscp: stream.Packet.DSCP,
			},
			socketSpec{
				ns:   stream.RecvNS,
				addr: stream.Expected.Dst,
				ttl:  stream.Packet.TTL,
				dscp: 0,
			},
		)
	}

	for _, item := range need {
		key := socketKey(item.ns, item.addr)
		if _, exists := sockets[key]; exists {
			continue
		}

		sock, err := h.openOneSocket(ctx, item.ns, item.addr, item.ttl, item.dscp)
		if err != nil {
			closeAll()

			return nil, nil, err
		}

		sockets[key] = sock
	}

	return sockets, closeAll, nil
}

func (h *LinuxHost) openOneSocket(
	ctx context.Context,
	nsName string,
	bindAddr netip.AddrPort,
	ttl int,
	dscp uint8,
) (*streamSocket, error) {
	var created *streamSocket
	err := h.inNS(
		nsName,
		func() error {
			network := networkUDP4
			if bindAddr.Addr().Is6() {
				network = networkUDP6
			}

			listenCfg := net.ListenConfig{
				Control:   nil,
				KeepAlive: 0,
				KeepAliveConfig: net.KeepAliveConfig{
					Enable:   false,
					Idle:     0,
					Interval: 0,
					Count:    0,
				},
			}
			conn, listenErr := listenCfg.ListenPacket(ctx, network, bindAddr.String())
			if listenErr != nil {
				h.logger.Error(
					"listen udp socket failed",
					"ns",
					nsName,
					"addr",
					bindAddr,
					"err",
					listenErr,
				)

				return fmt.Errorf("listen %s in %s: %w", bindAddr, nsName, listenErr)
			}

			if dfErr := h.setDontFragment(conn, bindAddr.Addr().Is6()); dfErr != nil {
				_ = conn.Close()

				return dfErr
			}

			sock := &streamSocket{
				conn:     conn,
				p4:       nil,
				p6:       nil,
				isV6:     bindAddr.Addr().Is6(),
				observed: atomic.Pointer[netip.AddrPort]{},
			}

			if cfgErr := h.configurePacketConn(sock, ttl, dscp); cfgErr != nil {
				_ = conn.Close()

				return cfgErr
			}

			created = sock

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return created, nil
}

func (h *LinuxHost) configurePacketConn(sock *streamSocket, ttl int, dscp uint8) error {
	trafficClass := 0
	if dscp > 0 {
		var err error
		trafficClass, err = runner.DSCPToTrafficClass(dscp)
		if err != nil {
			h.logger.Error("invalid packet DSCP", "dscp", dscp, "err", err)

			return fmt.Errorf("invalid DSCP %d: %w", dscp, err)
		}
	}

	if sock.isV6 {
		return h.configureV6PacketConn(sock, ttl, trafficClass, dscp)
	}

	return h.configureV4PacketConn(sock, ttl, trafficClass, dscp)
}

func (h *LinuxHost) configureV6PacketConn(
	sock *streamSocket,
	ttl int,
	trafficClass int,
	dscp uint8,
) error {
	conn6 := ipv6.NewPacketConn(sock.conn)
	if err := conn6.SetHopLimit(ttl); err != nil {
		h.logger.Error("set hop limit failed", "err", err)

		return fmt.Errorf("set hop limit: %w", err)
	}

	if trafficClass > 0 {
		if err := conn6.SetTrafficClass(trafficClass); err != nil {
			h.logger.Error("set ipv6 traffic class failed", "dscp", dscp, "err", err)

			return fmt.Errorf("set ipv6 traffic class: %w", err)
		}
	}

	if err := conn6.SetControlMessage(ipv6.FlagDst|ipv6.FlagHopLimit, true); err != nil {
		h.logger.Error("set ipv6 control messages failed", "err", err)

		return fmt.Errorf("set ipv6 control messages: %w", err)
	}

	sock.p6 = conn6

	return nil
}

func (h *LinuxHost) configureV4PacketConn(
	sock *streamSocket,
	ttl int,
	trafficClass int,
	dscp uint8,
) error {
	conn4 := ipv4.NewPacketConn(sock.conn)
	if err := conn4.SetTTL(ttl); err != nil {
		h.logger.Error("set ttl failed", "err", err)

		return fmt.Errorf("set ttl: %w", err)
	}

	if trafficClass > 0 {
		if err := conn4.SetTOS(trafficClass); err != nil {
			h.logger.Error("set ipv4 TOS failed", "dscp", dscp, "err", err)

			return fmt.Errorf("set ipv4 TOS: %w", err)
		}
	}

	if err := conn4.SetControlMessage(ipv4.FlagDst|ipv4.FlagTTL, true); err != nil {
		h.logger.Error("set ipv4 control messages failed", "err", err)

		return fmt.Errorf("set ipv4 control messages: %w", err)
	}

	sock.p4 = conn4

	return nil
}

func (h *LinuxHost) setDontFragment(conn net.PacketConn, isV6 bool) error {
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		h.logger.Error("unexpected packet connection type", "err", errNotUDPConn)

		return errNotUDPConn
	}

	rawConn, err := udpConn.SyscallConn()
	if err != nil {
		h.logger.Error("read raw socket failed", "err", err)

		return fmt.Errorf("read raw socket: %w", err)
	}

	var optErr error
	ctrlErr := rawConn.Control(func(sockFD uintptr) {
		if isV6 {
			optErr = syscall.SetsockoptInt(
				int(sockFD),
				unix.IPPROTO_IPV6,
				unix.IPV6_MTU_DISCOVER,
				unix.IPV6_PMTUDISC_DO,
			)

			return
		}

		optErr = syscall.SetsockoptInt(
			int(sockFD),
			unix.IPPROTO_IP,
			unix.IP_MTU_DISCOVER,
			unix.IP_PMTUDISC_DO,
		)
	})
	if ctrlErr != nil {
		h.logger.Error("socket control failed", "err", ctrlErr)

		return fmt.Errorf("socket control: %w", ctrlErr)
	}

	if optErr != nil {
		h.logger.Error("set DF sockopt failed", "err", optErr)

		return fmt.Errorf("set DF sockopt: %w", optErr)
	}

	return nil
}

func sendStreamLoop(
	ctx context.Context,
	runID uint64,
	streamID uint32,
	stream runner.Stream,
	mtu int,
	sock *streamSocket,
	replySock *streamSocket,
	cnt *streamCounters,
	stop <-chan struct{},
) {
	rate := stream.RatePPS
	if rate <= 0 {
		rate = defaultFallbackRatePPS
	}

	payloadSize := streamPayloadBytes(stream, mtu)
	buf := make([]byte, payloadSize)
	binary.BigEndian.PutUint64(buf[0:8], runID)
	binary.BigEndian.PutUint32(buf[8:12], streamID)

	interval := time.Second / time.Duration(rate)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var seq uint64

	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case now := <-ticker.C:
			dst := stream.Packet.Dst
			if replySock != nil {
				obs := replySock.observed.Load()
				if obs == nil {
					continue
				}

				dst = *obs
			}

			seq++
			binary.BigEndian.PutUint64(buf[12:20], seq)
			binary.BigEndian.PutUint64(buf[20:28], uint64(now.UnixNano()))

			udpDst := net.UDPAddrFromAddrPort(dst)
			if _, err := sock.conn.WriteTo(buf, udpDst); err != nil {
				cnt.sendErrors.Add(1)
			} else {
				cnt.sent.Add(1)
			}
		}
	}
}

func (h *LinuxHost) readStreamLoop(
	runID uint64,
	streamID uint32,
	stream runner.Stream,
	sock *streamSocket,
	cnt *streamCounters,
	done <-chan struct{},
) {
	buf := make([]byte, maxUDPBufferBytes)
	seen := make(map[uint64]struct{})

	for {
		select {
		case <-done:
			return
		default:
		}

		readBytes, src, dst, ttl, err := h.readWithMeta(sock, buf)
		if err != nil {
			return
		}

		if readBytes < packetHeaderBytes {
			continue
		}

		if binary.BigEndian.Uint64(buf[0:8]) != runID {
			continue
		}

		if binary.BigEndian.Uint32(buf[8:12]) != streamID {
			continue
		}

		seq := binary.BigEndian.Uint64(buf[12:20])
		if _, dup := seen[seq]; dup {
			cnt.duplicates.Add(1)

			continue
		}

		seen[seq] = struct{}{}
		srcCopy := src
		sock.observed.CompareAndSwap(nil, &srcCopy)
		cnt.received.Add(1)

		if first := sock.observed.Load(); first != nil &&
			stream.Expected.Src.Port() == 0 && src.Port() != first.Port() {
			cnt.portChanged.Add(1)
		}

		if !matchSrc(src, stream.Expected.Src) {
			cnt.wrongSrc.Add(1)
		}

		if dst != stream.Expected.Dst.Addr() {
			cnt.wrongDst.Add(1)
		}

		if ttl != stream.Expected.TTL {
			cnt.wrongTTL.Add(1)
		}
	}
}

func (h *LinuxHost) readWithMeta(
	sock *streamSocket,
	buf []byte,
) (int, netip.AddrPort, netip.Addr, int, error) {
	if sock.isV6 {
		return h.readV6Meta(sock, buf)
	}

	return h.readV4Meta(sock, buf)
}

func (h *LinuxHost) readV6Meta(
	sock *streamSocket,
	buf []byte,
) (int, netip.AddrPort, netip.Addr, int, error) {
	readBytes, ctrlMsg, rawSrc, err := sock.p6.ReadFrom(buf)
	if err != nil {
		if !errors.Is(err, net.ErrClosed) {
			h.logger.Warn("read ipv6 packet failed", "err", err)
		}

		return 0, netip.AddrPort{}, netip.Addr{}, 0, fmt.Errorf("read ipv6 packet: %w", err)
	}

	srcAP := udpAddrToAddrPort(rawSrc)
	dstAddr := netip.Addr{}
	hop := 0
	if ctrlMsg != nil {
		if addr, ok := netip.AddrFromSlice(ctrlMsg.Dst); ok {
			dstAddr = addr.Unmap()
		}

		hop = ctrlMsg.HopLimit
	}

	return readBytes, srcAP, dstAddr, hop, nil
}

func (h *LinuxHost) readV4Meta(
	sock *streamSocket,
	buf []byte,
) (int, netip.AddrPort, netip.Addr, int, error) {
	readBytes, ctrlMsg, rawSrc, err := sock.p4.ReadFrom(buf)
	if err != nil {
		if !errors.Is(err, net.ErrClosed) {
			h.logger.Warn("read ipv4 packet failed", "err", err)
		}

		return 0, netip.AddrPort{}, netip.Addr{}, 0, fmt.Errorf("read ipv4 packet: %w", err)
	}

	srcAP := udpAddrToAddrPort(rawSrc)
	dstAddr := netip.Addr{}
	ttl := 0
	if ctrlMsg != nil {
		if addr, ok := netip.AddrFromSlice(ctrlMsg.Dst); ok {
			dstAddr = addr.Unmap()
		}

		ttl = ctrlMsg.TTL
	}

	return readBytes, srcAP, dstAddr, ttl, nil
}

func udpAddrToAddrPort(addr net.Addr) netip.AddrPort {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}

	ap := udpAddr.AddrPort()

	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func matchSrc(got netip.AddrPort, want netip.AddrPort) bool {
	if got.Addr() != want.Addr() {
		return false
	}

	if want.Port() != 0 && got.Port() != want.Port() {
		return false
	}

	return true
}

func payloadBytesForMTU(mtu int, isV6 bool) int {
	overhead := ipv4OverheadBytes
	if isV6 {
		overhead = ipv6OverheadBytes
	}

	size := mtu - overhead
	if size < packetHeaderBytes {
		return packetHeaderBytes
	}

	return size
}

func streamPayloadBytes(stream runner.Stream, mtu int) int {
	if stream.PayloadMTUMinus > 0 {
		size := mtu - stream.PayloadMTUMinus
		if size < packetHeaderBytes {
			return packetHeaderBytes
		}

		return size
	}

	return payloadBytesForMTU(mtu, stream.Packet.Dst.Addr().Is6())
}

func findReplySocket(
	streams []runner.Stream,
	sockets map[string]*streamSocket,
	replyTo string,
) *streamSocket {
	for _, stream := range streams {
		if stream.Name == replyTo {
			return sockets[socketKey(stream.RecvNS, stream.Expected.Dst)]
		}
	}

	return nil
}

func socketKey(nsName string, addr netip.AddrPort) string {
	return nsName + "|" + addr.String()
}

func (h *LinuxHost) randomRunID() (uint64, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		h.logger.Error("generate run id failed", "err", err)

		return 0, fmt.Errorf("generate run id: %w", err)
	}

	return binary.BigEndian.Uint64(raw[:]), nil
}

func (h *LinuxHost) startStreamProgress(
	startTime time.Time,
	counts []streamCounters,
) func() {
	if h.logger == nil {
		return func() {}
	}

	return startProgressTicker(func() {
		var totalSent uint64
		var totalRecv uint64
		var totalErr uint64

		for idx := range counts {
			totalSent += counts[idx].sent.Load()
			totalRecv += counts[idx].received.Load()
			totalErr += counts[idx].sendErrors.Load()
		}

		h.logger.Info(
			"UDP stream progress",
			"elapsed_s",
			time.Since(startTime).Round(time.Millisecond).Seconds(),
			"streams",
			len(counts),
			"sent",
			totalSent,
			"received",
			totalRecv,
			"send_errors",
			totalErr,
		)
	})
}
