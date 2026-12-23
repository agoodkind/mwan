// Package stream defines the Stream and Packet types
// shared by loadgen and tests, plus generic post-test
// checks for packet loss and expected packet headers.
//
// Example:
//
//	ArrivedAsExpected compares every received packet's
//	observed source address, source port, destination
//	address, destination port, and TTL against
//	Stream.Expected without special cases for IP
//	version or traffic direction.
package stream

import (
	"fmt"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/result"
)

// Packet describes IP addresses, UDP ports, and TTL or
// Hop Limit for a sent packet template, an expected
// received packet, or an observed received packet.
type Packet struct {
	SrcAddr netip.Addr
	SrcPort uint16
	DstAddr netip.Addr
	DstPort uint16
	TTL     int
}

// Stream defines one unidirectional numbered UDP
// packet template sent at a fixed rate.
type Stream struct {
	Name     string
	SendNS   string
	RecvNS   string
	Packet   Packet
	Expected Packet
	Rate     int
	Limit    uint64
	ReplyTo  string
}

// Stats records sent, received, lost, and distinct
// observed packet headers for one Stream.
type Stats struct {
	Name       string
	Expected   Packet
	Sent       uint64
	Received   uint64
	Lost       uint64
	OutOfOrder uint64
	Duplicates uint64
	Observed   []Packet
	SenderErr  string
	RecvErr    string
}

// Snapshot summarizes counters and observed headers
// across every stream in one Traffic handle.
type Snapshot struct {
	Streams  []Stats
	Sent     uint64
	Received uint64
	Lost     uint64
	HasData  bool
}

// Traffic represents running or stopped packet streams
// produced by loadgen.
type Traffic interface {
	Stop()
	Snapshot() Snapshot
}

// PacketLossCheck evaluates whether every numbered UDP
// packet sent arrived at its receiver.
type PacketLossCheck struct {
	traffic Traffic
}

// NoPacketLoss asserts that every numbered UDP packet
// sent arrived at its receiver.
//
// Callstack: test > [stream]
//
// What it does:
//  1. Wraps traffic for post-test evaluation.
//
// Example:
//
//	Sent=100, Received=95 -> VerdictFail ("lost 5 of 100 packets").
func NoPacketLoss(traffic Traffic) PacketLossCheck {
	return PacketLossCheck{traffic: traffic}
}

// Name returns "no-packet-loss".
//
// Callstack: harness > [stream]
//
// What it does:
//  1. Returns the constant check identifier.
//
// Example:
//
//	"no-packet-loss"
func (PacketLossCheck) Name() string { return "no-packet-loss" }

// Evaluate reads traffic counters and returns the
// packet-loss check result.
//
// Callstack: harness > [stream]
//
// What it does:
//  1. Returns StateNotMeasured and VerdictFail when
//     traffic is nil or zero packets were sent.
//  2. Returns VerdictFail with exact lost count when
//     Lost > 0 or any stream recorded a socket error.
//
// Example:
//
//	Sent=100, Received=100 -> StateMeasured, VerdictPass.
func (chk PacketLossCheck) Evaluate() result.Check {
	if chk.traffic == nil {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateNotMeasured,
			Verdict: result.VerdictFail,
			Detail:  "traffic handle is nil",
		}
	}

	snap := chk.traffic.Snapshot()
	if !snap.HasData {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateNotMeasured,
			Verdict: result.VerdictFail,
			Detail:  "zero packets sent; missing traffic data",
		}
	}

	for _, item := range snap.Streams {
		if item.SenderErr != "" || item.RecvErr != "" {
			return result.Check{
				Name:    chk.Name(),
				State:   result.StateNotMeasured,
				Verdict: result.VerdictFail,
				Detail: fmt.Sprintf(
					"stream %s error: send=%q recv=%q",
					item.Name,
					item.SenderErr,
					item.RecvErr,
				),
			}
		}
	}

	if snap.Lost > 0 {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateMeasured,
			Verdict: result.VerdictFail,
			Detail:  fmt.Sprintf("lost %d of %d packets", snap.Lost, snap.Sent),
		}
	}

	return result.Check{
		Name:    chk.Name(),
		State:   result.StateMeasured,
		Verdict: result.VerdictPass,
		Detail:  fmt.Sprintf("received all %d packets", snap.Received),
	}
}

// ArrivedAsExpectedCheck compares every received
// packet's observed SrcAddr, SrcPort, DstAddr,
// DstPort, and TTL against Stream.Expected.
type ArrivedAsExpectedCheck struct {
	traffic Traffic
}

// ArrivedAsExpected asserts that every received packet
// across every stream matches its Stream.Expected
// addresses, ports (when non-zero), and TTL/Hop Limit.
//
// Callstack: test > [stream]
//
// What it does:
//  1. Wraps traffic for generic header verification.
//
// Example:
//
//	If ipv4-out arrives with TTL 64 instead of 63,
//	ArrivedAsExpected returns VerdictFail.
func ArrivedAsExpected(traffic Traffic) ArrivedAsExpectedCheck {
	return ArrivedAsExpectedCheck{traffic: traffic}
}

// Name returns "arrived-as-expected".
//
// Callstack: harness > [stream]
//
// What it does:
//  1. Returns the constant check identifier.
//
// Example:
//
//	"arrived-as-expected"
func (ArrivedAsExpectedCheck) Name() string { return "arrived-as-expected" }

// Evaluate inspects observed received packet headers
// for every stream and compares them with Expected.
//
// Callstack: harness > [stream]
//
// What it does:
//  1. Returns StateNotMeasured and VerdictFail if
//     traffic is nil, zero streams exist, or any
//     stream observed zero packets.
//  2. Compares each observed packet's SrcAddr,
//     SrcPort (when Expected.SrcPort > 0), DstAddr,
//     DstPort (when Expected.DstPort > 0), and TTL
//     against Expected.
//
// Example:
//
//	When all four clean-restart streams arrive with
//	expected translated addresses and TTL 63, returns
//	StateMeasured and VerdictPass.
func (chk ArrivedAsExpectedCheck) Evaluate() result.Check {
	if chk.traffic == nil {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateNotMeasured,
			Verdict: result.VerdictFail,
			Detail:  "traffic handle is nil",
		}
	}

	snap := chk.traffic.Snapshot()
	if len(snap.Streams) == 0 {
		return result.Check{
			Name:    chk.Name(),
			State:   result.StateNotMeasured,
			Verdict: result.VerdictFail,
			Detail:  "zero streams recorded",
		}
	}

	totalObserved := 0

	for _, item := range snap.Streams {
		if len(item.Observed) == 0 {
			return result.Check{
				Name:    chk.Name(),
				State:   result.StateNotMeasured,
				Verdict: result.VerdictFail,
				Detail:  fmt.Sprintf("stream %s observed zero received packets", item.Name),
			}
		}

		for _, got := range item.Observed {
			totalObserved++
			if detail := comparePacket(item.Name, got, item.Expected); detail != "" {
				return result.Check{
					Name:    chk.Name(),
					State:   result.StateMeasured,
					Verdict: result.VerdictFail,
					Detail:  detail,
				}
			}
		}
	}

	return result.Check{
		Name:    chk.Name(),
		State:   result.StateMeasured,
		Verdict: result.VerdictPass,
		Detail:  fmt.Sprintf("verified %d observed packet header tuple(s)", totalObserved),
	}
}

func comparePacket(name string, got Packet, want Packet) string {
	gotSrc := got.SrcAddr.Unmap()
	wantSrc := want.SrcAddr.Unmap()
	if gotSrc != wantSrc {
		return fmt.Sprintf("stream %s src addr %s, want %s", name, gotSrc, wantSrc)
	}

	if want.SrcPort > 0 && got.SrcPort != want.SrcPort {
		return fmt.Sprintf("stream %s src port %d, want %d", name, got.SrcPort, want.SrcPort)
	}

	gotDst := got.DstAddr.Unmap()
	wantDst := want.DstAddr.Unmap()
	if gotDst != wantDst {
		return fmt.Sprintf("stream %s dst addr %s, want %s", name, gotDst, wantDst)
	}

	if want.DstPort > 0 && got.DstPort != want.DstPort {
		return fmt.Sprintf("stream %s dst port %d, want %d", name, got.DstPort, want.DstPort)
	}

	if want.TTL > 0 && got.TTL != want.TTL {
		return fmt.Sprintf("stream %s ttl %d, want %d", name, got.TTL, want.TTL)
	}

	return ""
}
