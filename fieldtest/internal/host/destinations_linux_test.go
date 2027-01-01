//go:build linux

package host

// Concurrent UDP destinations can reply out of order. A second reply
// for the first destination must not replace the missing second reply.

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDestinationBatch(t *testing.T) {
	t.Parallel()
	client := netip.MustParseAddrPort("[2001:db8:10::2]:48840")
	first := netip.MustParseAddrPort("[2001:db8:20::1000]:48841")
	second := netip.MustParseAddrPort("[2001:db8:20::1001]:48841")
	batch := destinationBatch{
		client:  &streamSocket{},
		server:  &streamSocket{},
		payload: make([]byte, 16),
		buffer:  make([]byte, 16),
	}
	batch.addresses[0] = first
	batch.addresses[1] = second
	batch.stream.Packet.Src = client
	batch.stream.Expected.Src = client
	batch.stream.Expected.TTL = 63

	var requested, replied [2]bool
	binary.BigEndian.PutUint64(batch.buffer, 33)
	if !batch.accept(batch.server, 32, requested[:], 16, client, second.Addr(), 63) {
		t.Fatal("rejected an out-of-order request")
	}

	if batch.accept(batch.client, 32, replied[:], 16, first, client.Addr(), 63) {
		t.Fatal("accepted a reply from a different address")
	}

	if !batch.accept(batch.client, 32, replied[:], 16, second, client.Addr(), 63) {
		t.Fatal("rejected the reply from the expected address")
	}

	if batch.accept(batch.client, 32, replied[:], 16, second, client.Addr(), 63) {
		t.Fatal("counted a duplicate reply")
	}

	binary.BigEndian.PutUint64(batch.buffer, 31)
	if batch.accept(batch.server, 32, requested[:], 16, client, first.Addr(), 63) {
		t.Fatal("counted a stale packet")
	}

	binary.BigEndian.PutUint64(batch.buffer, 32)
	if batch.accept(batch.server, 32, requested[:], 16, client, first.Addr(), 64) {
		t.Fatal("accepted an unchanged hop limit")
	}

	batch.buffer[12] = 1
	if batch.accept(batch.server, 32, requested[:], 16, client, first.Addr(), 63) {
		t.Fatal("accepted a damaged payload")
	}

	batch.buffer[12] = 0
	if !batch.accept(batch.server, 32, requested[:], 16, client, first.Addr(), 63) {
		t.Fatal("rejected a valid request")
	}
}
