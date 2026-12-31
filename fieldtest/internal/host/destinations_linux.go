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

	"golang.org/x/net/ipv6"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const destinationTimeout = 2 * time.Second

var errUnexpectedDatagram = errors.New("unexpected UDP datagram")

// EchoDestinations verifies both directions for each address before advancing.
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

	data := make([]byte, payloadBytesForMTU(mtu, client.isV6))
	buffer := make([]byte, mtu)

	for index := range count {
		if err := ctx.Err(); err != nil {
			slog.Error("UDP probe canceled", "destination", destination, "err", err)

			return fmt.Errorf("probe destination %s: %w", destination, err)
		}

		if err := setEchoDeadlines(client, server); err != nil {
			return err
		}

		binary.BigEndian.PutUint64(data, uint64(index))
		if _, err := client.conn.WriteTo(data, net.UDPAddrFromAddrPort(destination)); err != nil {
			slog.Error("Failed to send UDP request", "destination", destination, "err", err)

			return fmt.Errorf("send request to %s: %w", destination, err)
		}

		peer, err := h.readDestination(
			server,
			data,
			buffer,
			stream.Expected.Src,
			destination.Addr(),
			stream.Expected.TTL,
		)
		if err != nil {
			slog.Error("Failed to receive UDP request", "destination", destination, "err", err)

			return fmt.Errorf("receive request at %s: %w", destination, err)
		}

		if server.isV6 {
			control := &ipv6.ControlMessage{Src: destination.Addr().AsSlice()}
			_, err = server.p6.WriteTo(data, control, net.UDPAddrFromAddrPort(peer))
		} else {
			_, err = server.conn.WriteTo(data, net.UDPAddrFromAddrPort(peer))
		}

		if err != nil {
			slog.Error("Failed to send UDP reply", "destination", destination, "err", err)

			return fmt.Errorf("send reply from %s: %w", destination, err)
		}

		if _, err := h.readDestination(
			client,
			data,
			buffer,
			destination,
			stream.Packet.Src.Addr(),
			stream.Expected.TTL,
		); err != nil {
			slog.Error("Failed to receive UDP reply", "destination", destination, "err", err)

			return fmt.Errorf("receive reply from %s: %w", destination, err)
		}

		destination = netip.AddrPortFrom(destination.Addr().Next(), destination.Port())
	}

	return nil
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

func (h *LinuxHost) readDestination(
	sock *streamSocket,
	data []byte,
	buffer []byte,
	source netip.AddrPort,
	dest netip.Addr,
	ttl int,
) (netip.AddrPort, error) {
	size, from, receivedDest, hops, err := h.readWithMeta(sock, buffer)
	if err != nil {
		return netip.AddrPort{}, err
	}

	if !matchSrc(from, source) || receivedDest != dest || hops != ttl ||
		!bytes.Equal(buffer[:size], data) {
		slog.Error(
			"Unexpected UDP datagram",
			"from",
			from,
			"destination",
			receivedDest,
			"hops",
			hops,
			"size",
			size,
			"err",
			errUnexpectedDatagram,
		)

		return netip.AddrPort{}, fmt.Errorf(
			"%w: source=%s destination=%s ttl=%d bytes=%d",
			errUnexpectedDatagram,
			from,
			receivedDest,
			hops,
			size,
		)
	}

	return from, nil
}
