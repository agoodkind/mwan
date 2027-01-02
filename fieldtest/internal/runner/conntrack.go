package runner

// A connection tracking session uses one management connection for a test.
// For example, the test can compare the switch process before and after
// removing UDP connections for one source address and port pair.

import (
	"context"
	"net/netip"
)

// CTCounts records switch-wide totals. Both
// counts connections in hardware in both
// directions. Pending includes all queued
// offloads, including unrelated operations.
type CTCounts struct {
	Active  int
	Both    int
	Pending int
}

// ConntrackSession provides detailed OVS observations and scoped cleanup.
type ConntrackSession struct {
	VSwitchdPID func() (int, error)
	Dump        func() (string, error)
	Counts      func() (CTCounts, error)
	ReleaseUDP  func(zone uint16, source netip.AddrPort, destinationPort uint16) error
	Close       func()
}

// ConntrackGateway opens one session for repeated connection checks.
type ConntrackGateway interface {
	OpenConntrackSession(ctx context.Context) (ConntrackSession, error)
}

// DestinationHost verifies full-size requests and replies for consecutive
// UDP destinations starting with the address in the stream.
type DestinationHost interface {
	PrepareDestinations(ctx context.Context, namespace string, prefix netip.Prefix) (Undo, error)
	LinkMTU(namespace, link string) (int, error)
	EchoDestinations(ctx context.Context, stream Stream, mtu, count int) error
}
