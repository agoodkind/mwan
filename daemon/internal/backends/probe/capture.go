package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/observation"
	"goodkind.io/mwan/core/observation/contract"
	"goodkind.io/mwan/daemon/internal/netif"
)

type ingressCapture struct {
	connection  *packet.Conn
	raw         syscall.RawConn
	ready       observation.CaptureReady
	mu          sync.Mutex
	frames      []observation.TCPIngress
	err         error
	done        chan struct{}
	stopContext func() bool
	notify      chan<- struct{}
	closing     atomic.Bool
	finishOnce  sync.Once
	finishError error
}

const captureReadBufferBytes = 65536

var (
	errCaptureBridgeMissing   = errors.New("provider capture bridge is unavailable")
	errCaptureNotBridge       = errors.New("provider capture interface is not a bridge")
	errCapturePortNotAttached = errors.New(
		"provider capture port is not attached to the configured bridge",
	)
	errCaptureMACInvalid  = errors.New("provider capture destination MAC is invalid")
	errCaptureFDBMissing  = errors.New("provider capture forwarding database is unavailable")
	errCaptureMACMismatch = errors.New(
		"provider capture MAC does not match the current bridge forwarding database",
	)
	errCaptureIfaceMissing = errors.New("provider capture kernel interface is unavailable")
	errCaptureSocketOpen   = errors.New("provider capture socket cannot be opened")
	errCapturePromiscuous  = errors.New(
		"provider capture cannot observe forwarded bridge traffic",
	)
	errCaptureDeadlineMissing  = errors.New("provider capture deadline is unavailable")
	errCaptureDeadlineFailed   = errors.New("provider capture deadline cannot be set")
	errCaptureRawUnavailable   = errors.New("provider capture raw socket is unavailable")
	errCaptureTimestampUnavail = errors.New("provider capture kernel timestamps are unavailable")
	errCapturePanic            = errors.New("provider ingress capture panicked")
	errCaptureFrameBound       = errors.New("provider ingress capture exceeded its frame bound")
	errCaptureTruncated        = errors.New("provider capture packet or timestamp was truncated")
	errCaptureTimestampSize    = errors.New("provider capture kernel timestamp has an invalid size")
	errCaptureTimestampInvalid = errors.New("provider capture kernel timestamp is invalid")
	errCaptureTimestampMissing = errors.New("provider capture packet has no kernel timestamp")
	errCaptureStatsInvalid     = errors.New(
		"provider ingress capture statistics are unavailable or report dropped packets",
	)
)

func openIngressCapture(
	ctx context.Context,
	log *slog.Logger,
	provider observation.ProviderIngress,
	limit int,
	notify chan<- struct{},
) (*ingressCapture, error) {
	target, err := verifyCaptureBridgePort(provider)
	if err != nil {
		return nil, err
	}

	connection, raw, device, err := openCaptureSocket(ctx, target.bridgeIndex)
	if err != nil {
		return nil, err
	}

	capture := &ingressCapture{
		connection: connection,
		raw:        raw,
		ready: observation.CaptureReady{
			ConnectionID:    provider.ConnectionID,
			Interface:       device.Name,
			PortInterface:   target.portName,
			DestinationMAC:  target.mac.String(),
			At:              time.Now().UTC(),
			FinishedAt:      time.Time{},
			Statistics:      nil,
			StatisticsError: "",
			ReaderError:     "",
		},
		frames:      nil,
		err:         nil,
		done:        make(chan struct{}),
		stopContext: nil,
		mu:          sync.Mutex{},
		notify:      notify,
		closing:     atomic.Bool{},
		finishOnce:  sync.Once{},
		finishError: nil,
	}
	capture.stopContext = context.AfterFunc(ctx, func() { _ = connection.Close() })
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				capture.mu.Lock()
				capture.err = fmt.Errorf("%w: %v", errCapturePanic, recovered)
				capture.mu.Unlock()
			}

			close(capture.done)
		}()
		capture.read(ctx, provider, limit, log)
	}()

	return capture, nil
}

type captureBridgePort struct {
	bridgeIndex int
	portName    string
	mac         net.HardwareAddr
}

func verifyCaptureBridgePort(
	provider observation.ProviderIngress,
) (captureBridgePort, error) {
	bridge, err := netlink.LinkByName(provider.Bridge)
	if err != nil {
		return captureBridgePort{}, errCaptureBridgeMissing
	}

	if bridge.Type() != "bridge" {
		return captureBridgePort{}, errCaptureNotBridge
	}

	port, err := netlink.LinkByName(provider.PortInterface)
	if err != nil || port.Attrs().MasterIndex != bridge.Attrs().Index {
		return captureBridgePort{}, errCapturePortNotAttached
	}

	mac, err := net.ParseMAC(provider.DestinationMAC)
	if err != nil {
		return captureBridgePort{}, errCaptureMACInvalid
	}

	entries, err := netif.NeighList(port.Attrs().Index, unix.AF_BRIDGE)
	if err != nil {
		return captureBridgePort{}, errCaptureFDBMissing
	}

	matched := false

	for _, entry := range entries {
		if entry.LinkIndex == port.Attrs().Index && bytes.Equal(entry.HardwareAddr, mac) &&
			entry.State&unix.NUD_FAILED == 0 {
			matched = true
		}
	}

	if !matched {
		return captureBridgePort{}, errCaptureMACMismatch
	}

	return captureBridgePort{
		bridgeIndex: bridge.Attrs().Index,
		portName:    port.Attrs().Name,
		mac:         mac,
	}, nil
}

func openCaptureSocket(
	ctx context.Context,
	bridgeIndex int,
) (*packet.Conn, syscall.RawConn, *net.Interface, error) {
	device, err := net.InterfaceByIndex(bridgeIndex)
	if err != nil {
		return nil, nil, nil, errCaptureIfaceMissing
	}

	connection, err := packet.Listen(device, packet.Raw, unix.ETH_P_ALL, nil)
	if err != nil {
		return nil, nil, nil, errCaptureSocketOpen
	}

	if err := connection.SetPromiscuous(true); err != nil {
		_ = connection.Close()

		return nil, nil, nil, errCapturePromiscuous
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		_ = connection.Close()

		return nil, nil, nil, errCaptureDeadlineMissing
	}

	if err := connection.SetReadDeadline(deadline); err != nil {
		_ = connection.Close()

		return nil, nil, nil, errCaptureDeadlineFailed
	}

	raw, err := connection.SyscallConn()
	if err != nil {
		_ = connection.Close()

		return nil, nil, nil, errCaptureRawUnavailable
	}

	var optionErr error
	err = raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1)
	})
	if err != nil || optionErr != nil {
		_ = connection.Close()

		return nil, nil, nil, errCaptureTimestampUnavail
	}

	return connection, raw, device, nil
}

func (capture *ingressCapture) read(
	ctx context.Context,
	provider observation.ProviderIngress,
	limit int,
	log *slog.Logger,
) {
	buffer := make([]byte, captureReadBufferBytes)
	control := make([]byte, unix.CmsgSpace(binary.Size(unix.Timespec{})))

	for {
		count, observedAt, err := capture.receive(buffer, control)
		if err != nil {
			if !capture.closing.Load() && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				capture.mu.Lock()
				capture.err = fmt.Errorf(
					"provider ingress capture failed before completion: %w",
					err,
				)
				capture.mu.Unlock()
				log.WarnContext(
					ctx,
					"provider ingress capture failed before completion",
					"err",
					err,
					"connection_id",
					provider.ConnectionID,
					"family",
					provider.Family,
					"interface",
					capture.ready.Interface,
				)
			}

			return
		}

		frame, matched := decodeIngress(buffer[:count], provider, observedAt)
		if !matched {
			continue
		}

		capture.mu.Lock()
		if len(capture.frames) >= limit {
			capture.err = errCaptureFrameBound
			capture.mu.Unlock()

			return
		}

		capture.frames = append(capture.frames, frame)
		capture.mu.Unlock()
		select {
		case capture.notify <- struct{}{}:
		default:
		}
	}
}

func (capture *ingressCapture) receive(buffer, control []byte) (int, time.Time, error) {
	var count, controlCount, flags int
	var receiveErr error
	err := capture.raw.Read(func(fd uintptr) bool {
		count, controlCount, flags, _, receiveErr = unix.Recvmsg(int(fd), buffer, control, 0)

		return !errors.Is(receiveErr, unix.EAGAIN) && !errors.Is(receiveErr, unix.EINTR)
	})
	if err != nil {
		return 0, time.Time{}, capture.receiveError("read", err)
	}

	if receiveErr != nil {
		return 0, time.Time{}, capture.receiveError("recvmsg", receiveErr)
	}

	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return 0, time.Time{}, capture.receiveError("recvmsg", errCaptureTruncated)
	}

	messages, err := unix.ParseSocketControlMessage(control[:controlCount])
	if err != nil {
		return 0, time.Time{}, capture.receiveError("parse-control", err)
	}

	for _, message := range messages {
		if message.Header.Level != unix.SOL_SOCKET ||
			message.Header.Type != unix.SO_TIMESTAMPNS_NEW {
			continue
		}

		// SO_TIMESTAMPNS_NEW uses two native-endian 64-bit values on both architectures.
		var timestamp unix.Timespec
		if len(message.Data) != binary.Size(timestamp) {
			return 0, time.Time{}, capture.receiveError("decode-timestamp", errCaptureTimestampSize)
		}

		if _, err := binary.Decode(message.Data, binary.NativeEndian, &timestamp); err != nil {
			return 0, time.Time{}, capture.receiveError("decode-timestamp", err)
		}

		if timestamp.Sec <= 0 || timestamp.Nsec < 0 || timestamp.Nsec >= int64(time.Second) {
			return 0, time.Time{}, capture.receiveError(
				"decode-timestamp",
				errCaptureTimestampInvalid,
			)
		}

		return count, time.Unix(timestamp.Sec, timestamp.Nsec).UTC(), nil
	}

	return 0, time.Time{}, capture.receiveError("decode-timestamp", errCaptureTimestampMissing)
}

func (capture *ingressCapture) receiveError(operation string, err error) error {
	return &net.OpError{
		Op:     operation,
		Net:    "packet",
		Source: nil,
		Addr:   capture.connection.LocalAddr(),
		Err:    err,
	}
}

func decodeIngress(
	data []byte,
	provider observation.ProviderIngress,
	observedAt time.Time,
) (observation.TCPIngress, bool) {
	var absent observation.TCPIngress
	decoded := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
	ethernet, foundEth := decoded.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if !foundEth || ethernet.DstMAC.String() != provider.DestinationMAC {
		return absent, false
	}

	tcp, foundTCP := decoded.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !foundTCP || !tcp.SYN || tcp.ACK {
		return absent, false
	}

	var source, destination netip.Addr
	switch provider.Family {
	case observation.FamilyIPv4:
		header, found := decoded.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if !found {
			return absent, false
		}

		source, _ = netip.AddrFromSlice(header.SrcIP)
		destination, _ = netip.AddrFromSlice(header.DstIP)
	case observation.FamilyIPv6:
		header, found := decoded.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
		if !found {
			return absent, false
		}

		source, _ = netip.AddrFromSlice(header.SrcIP)
		destination, _ = netip.AddrFromSlice(header.DstIP)
	default:
		return absent, false
	}

	return observation.TCPIngress{
		At:              observedAt,
		Source:          source.Unmap(),
		Destination:     destination.Unmap(),
		SourcePort:      uint16(tcp.SrcPort),
		Sequence:        tcp.Seq,
		DestinationPort: uint16(tcp.DstPort),
		DestinationMAC:  ethernet.DstMAC.String(),
		ConnectionID:    provider.ConnectionID,
	}, true
}

func (capture *ingressCapture) readySnapshot() observation.CaptureReady {
	capture.mu.Lock()
	defer capture.mu.Unlock()

	return capture.ready
}

func (capture *ingressCapture) capturedFrames() []observation.TCPIngress {
	capture.mu.Lock()
	defer capture.mu.Unlock()

	return slices.Clone(capture.frames)
}

func (capture *ingressCapture) finish() error {
	capture.finishOnce.Do(func() {
		capture.stopContext()
		stats, statsErr := capture.connection.Stats()
		capture.closing.Store(true)
		_ = capture.connection.Close()
		<-capture.done
		capture.mu.Lock()
		defer capture.mu.Unlock()
		capture.ready.FinishedAt = time.Now().UTC()
		if statsErr != nil {
			capture.ready.StatisticsError = statsErr.Error()
		} else {
			capture.ready.Statistics = &contract.CaptureStatistics{
				Packets:          stats.Packets,
				Drops:            stats.Drops,
				FreezeQueueCount: stats.FreezeQueueCount,
			}
		}

		if capture.err != nil {
			capture.ready.ReaderError = capture.err.Error()
		}

		if statsErr != nil || stats.Drops != 0 {
			capture.finishError = errCaptureStatsInvalid
		}
	})
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.err != nil {
		return capture.err
	}

	return capture.finishError
}
