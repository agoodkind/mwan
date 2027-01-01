//go:build linux

package host

// A single ISP socket answers UDP requests to many local addresses.
// For example, a request to 2001:db8:20::1001 must get a reply from
// 2001:db8:20::1001 even when the next request uses a different address.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	destinationTimeout = 2 * time.Second
	// One window fits inside both UDP receive queues at full MTU.
	// Each packet identifies its address even if OVS reorders a batch.
	destinationWindow = 4
)

var errUnexpectedDatagram = errors.New("unexpected UDP datagram")

var errDestinationRange = errors.New(
	"expected a local IPv6 destination range inside a test namespace",
)

// PrepareDestinations delivers a range of IPv6 addresses to one socket.
//
// A local route avoids allocating one loopback address per connection.
// RouteAdd preserves existing routes. Cleanup removes only this test's route.
//
// Example:
//
//	The ISP can answer 2001:db8:20::1000 and 2001:db8:20::1001 with one route.
func (h *LinuxHost) PrepareDestinations(
	ctx context.Context,
	namespace string,
	prefix netip.Prefix,
) (runner.Undo, error) {
	if err := ctx.Err(); err != nil {
		slog.Error("Prepare destination route canceled", "err", err)

		return nil, fmt.Errorf("prepare destination route: %w", err)
	}

	if namespace == "" || !prefix.IsValid() || !prefix.Addr().Is6() ||
		!prefix.Addr().IsGlobalUnicast() ||
		prefix != prefix.Masked() {
		return nil, errDestinationRange
	}

	var route netlink.Route
	err := h.inNS(
		namespace,
		func() error {
			loopback, err := netlink.LinkByName(loopbackLink)
			if err != nil {
				slog.Error("Find test loopback failed", "namespace", namespace, "err", err)

				return fmt.Errorf("find test loopback: %w", err)
			}

			route.LinkIndex = loopback.Attrs().Index
			route.Dst = ipNet(prefix)
			route.Table = unix.RT_TABLE_LOCAL
			route.Type = unix.RTN_LOCAL
			route.Protocol = unix.RTPROT_STATIC
			if err := netlink.RouteAdd(&route); err != nil {
				slog.Error("Add test destination route failed", "prefix", prefix, "err", err)

				return fmt.Errorf("add local route for %s: %w", prefix, err)
			}

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return func(context.Context) error {
		return h.inNS(
			namespace,
			func() error {
				if err := netlink.RouteDel(&route); err != nil {
					slog.Error("Remove test destination route failed", "prefix", prefix, "err", err)

					return fmt.Errorf("remove local route for %s: %w", prefix, err)
				}

				return nil
			},
		)
	}, nil
}

// EchoDestinations verifies full-size datagrams in both directions.
//
// The client uses one UDP source port for all destinations. The server replies
// from the address that received each request.
//
// Example:
//
//	A two-address probe starting at 2001:db8:20::1000 expects its second
//	reply from 2001:db8:20::1001.
func (h *LinuxHost) EchoDestinations(
	ctx context.Context,
	stream runner.Stream,
	mtu int,
	count int,
) error {
	if count <= 0 {
		return errUnexpectedDatagram
	}

	client, err := h.openOneSocket(ctx, stream.SendNS, stream.Packet.Src, stream.Packet.TTL, 0)
	if err != nil {
		return err
	}
	defer client.conn.Close()

	destination := stream.Packet.Dst
	bind := destination
	if destination.Addr().Is6() {
		bind = netip.AddrPortFrom(netip.IPv6Unspecified(), destination.Port())
	} else if count != 1 {
		slog.Error("IPv4 requires one destination", "count", count, "err", errUnexpectedDatagram)

		return fmt.Errorf("%w: IPv4 requires one destination", errUnexpectedDatagram)
	}

	server, err := h.openOneSocket(ctx, stream.RecvNS, bind, stream.Packet.TTL, 0)
	if err != nil {
		return err
	}
	defer server.conn.Close()

	if server.isV6 {
		if err := allowDestinationSource(server.conn); err != nil {
			return err
		}
	}

	batch := destinationBatch{
		client:    client,
		server:    server,
		stream:    stream,
		addresses: [destinationWindow]netip.AddrPort{},
		payload:   make([]byte, payloadBytesForMTU(mtu, client.isV6)),
		buffer:    make([]byte, mtu),
	}

	total := uint64(count)
	for start := uint64(0); start < total; start += destinationWindow {
		if err := ctx.Err(); err != nil {
			slog.Error("UDP probe canceled", "destination", destination, "err", err)

			return fmt.Errorf("probe destination %s: %w", destination, err)
		}

		if err := setEchoDeadlines(client, server); err != nil {
			return err
		}

		width := min(total-start, destinationWindow)
		for i := range width {
			batch.addresses[i] = destination
			destination = netip.AddrPortFrom(destination.Addr().Next(), destination.Port())
		}

		if err := h.exchangeWindow(&batch, start, width); err != nil {
			slog.Error(
				"Destination exchange failed",
				"first",
				batch.addresses[0],
				"count",
				width,
				"err",
				err,
			)

			return fmt.Errorf("probe %d destinations from %s: %w", width, batch.addresses[0], err)
		}
	}

	return nil
}

// The kernel accepts incoming packets for a local route. FREEBIND also
// permits a reply with a source address that lacks a separate interface entry.
func allowDestinationSource(conn net.PacketConn) error {
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return errNotUDPConn
	}

	raw, err := udp.SyscallConn()
	if err != nil {
		slog.Error("Open IPv6 socket control failed", "err", err)

		return fmt.Errorf("get IPv6 socket: %w", err)
	}

	var optionErr error
	err = raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
	})
	if err = errors.Join(err, optionErr); err != nil {
		slog.Error("Enable IPv6 free bind failed", "err", err)

		return fmt.Errorf("set IPV6_FREEBIND: %w", err)
	}

	return nil
}

type destinationBatch struct {
	client, server  *streamSocket
	stream          runner.Stream
	addresses       [destinationWindow]netip.AddrPort
	payload, buffer []byte
}

func (h *LinuxHost) exchangeWindow(batch *destinationBatch, start, count uint64) error {
	for offset := range count {
		binary.BigEndian.PutUint64(batch.payload, start+offset)
		if _, err := batch.client.conn.WriteTo(
			batch.payload,
			net.UDPAddrFromAddrPort(batch.addresses[offset]),
		); err != nil {
			slog.Error(
				"Failed to send UDP request",
				"destination",
				batch.addresses[offset],
				"err",
				err,
			)

			return fmt.Errorf("send request to %s: %w", batch.addresses[offset], err)
		}
	}

	if err := h.receiveWindow(batch, batch.server, start, count); err != nil {
		return err
	}

	return h.receiveWindow(batch, batch.client, start, count)
}

func (h *LinuxHost) receiveWindow(
	batch *destinationBatch,
	sock *streamSocket,
	start uint64,
	count uint64,
) error {
	var seen [destinationWindow]bool

	for range count {
		size, from, dest, ttl, err := h.readWithMeta(sock, batch.buffer)
		if err != nil {
			return err
		}

		if !batch.accept(sock, start, seen[:count], size, from, dest, ttl) {
			slog.Error(
				"Unexpected UDP datagram",
				"from",
				from,
				"destination",
				dest,
				"hops",
				ttl,
				"size",
				size,
				"err",
				errUnexpectedDatagram,
			)

			return errUnexpectedDatagram
		}

		if sock == batch.client {
			continue
		}

		peer := net.UDPAddrFromAddrPort(from)
		if sock.isV6 {
			control := &ipv6.ControlMessage{Src: dest.AsSlice()}
			_, err = sock.p6.WriteTo(batch.payload, control, peer)
		} else {
			_, err = sock.conn.WriteTo(batch.payload, peer)
		}

		if err != nil {
			slog.Error("Failed to send UDP reply", "destination", dest, "err", err)

			return fmt.Errorf("send reply from %s: %w", dest, err)
		}
	}

	return nil
}

// A reordered reply still identifies its destination by sequence.
// A duplicate cannot stand in for a missing reply.
func (batch *destinationBatch) accept(
	sock *streamSocket,
	start uint64,
	seen []bool,
	size int,
	from netip.AddrPort,
	dest netip.Addr,
	ttl int,
) bool {
	if size != len(batch.payload) || ttl != batch.stream.Expected.TTL {
		return false
	}

	sequence := binary.BigEndian.Uint64(batch.buffer[:size])
	offset := sequence - start
	if offset >= uint64(len(seen)) || seen[offset] {
		return false
	}

	destination := batch.addresses[offset]
	expectedSource := batch.stream.Expected.Src
	expectedDestination := destination.Addr()
	if sock == batch.client {
		expectedSource = destination
		expectedDestination = batch.stream.Packet.Src.Addr()
	}

	binary.BigEndian.PutUint64(batch.payload, sequence)
	if !matchSrc(from, expectedSource) || dest != expectedDestination ||
		!bytes.Equal(batch.buffer[:size], batch.payload) {
		return false
	}

	seen[offset] = true

	return true
}

func setEchoDeadlines(client, server *streamSocket) error {
	deadline := time.Now().Add(destinationTimeout)
	if err := client.conn.SetDeadline(deadline); err != nil {
		slog.Error("Failed to set client deadline", "err", err)

		return fmt.Errorf("set client deadline: %w", err)
	}

	if err := server.conn.SetDeadline(deadline); err != nil {
		slog.Error("Failed to set server deadline", "err", err)

		return fmt.Errorf("set server deadline: %w", err)
	}

	return nil
}
