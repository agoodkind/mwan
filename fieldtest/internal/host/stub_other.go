//go:build !linux

package host

// Non-Linux stubs return ErrUnsupportedPlatform so mwan-fieldtest builds and
// passes unit tests cleanly on darwin/arm64 while executing Linux netlink,
// nftables, namespace socket, and SIOCETHTOOL operations on the load host.
//
// Example:
//
//	Calling VerifyManagementRoute on macOS returns ErrUnsupportedPlatform.

import (
	"context"
	"net"
)

// VerifyManagementRoute returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: gateway > [host]
//
// What it does:
//  1. Reports that kernel route inspection requires Linux.
//
// Example:
//
//	On darwin/arm64, returns ErrUnsupportedPlatform.
func VerifyManagementRoute(_ string, _ string) error {
	return ErrUnsupportedPlatform
}

// SetLinkMTU returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: harness > [host]
//
// What it does:
//  1. Reports that link MTU changes require Linux.
//
// Example:
//
//	On darwin/arm64, returns 0 and ErrUnsupportedPlatform.
func SetLinkMTU(_ string, _ string, _ int) (int, error) {
	return 0, ErrUnsupportedPlatform
}

// AddRoute returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: harness > [host]
//
// What it does:
//  1. Reports that route additions require Linux.
//
// Example:
//
//	On darwin/arm64, returns ErrUnsupportedPlatform.
func AddRoute(_ string, _ string, _ string, _ string) error {
	return ErrUnsupportedPlatform
}

// DelRoute returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: harness > [host]
//
// What it does:
//  1. Reports that route deletions require Linux.
//
// Example:
//
//	On darwin/arm64, returns ErrUnsupportedPlatform.
func DelRoute(_ string, _ string, _ string, _ string) error {
	return ErrUnsupportedPlatform
}

// WatchRoutes returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: harness > [host]
//
// What it does:
//  1. Reports that netlink route watching requires Linux.
//
// Example:
//
//	On darwin/arm64, returns nil and ErrUnsupportedPlatform.
func WatchRoutes(_ context.Context, _ string) (*RouteWatcher, error) {
	return nil, ErrUnsupportedPlatform
}

// ListenPacket returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: loadgen > [host]
//
// What it does:
//  1. Reports that Linux network namespace sockets
//     require Linux.
//
// Example:
//
//	On darwin/arm64, returns nil and ErrUnsupportedPlatform.
func ListenPacket(
	_ context.Context,
	_ string,
	_ string,
	_ string,
) (net.PacketConn, error) {
	return nil, ErrUnsupportedPlatform
}

// InstallDropRule returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: fault > [host]
//
// What it does:
//  1. Reports that nftables drop rules require Linux.
//
// Example:
//
//	On darwin/arm64, returns nil and ErrUnsupportedPlatform.
func InstallDropRule(_ string, _ string, _ int) (func() error, error) {
	return nil, ErrUnsupportedPlatform
}

// ClearFaultTable returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: restore > [host]
//
// What it does:
//  1. Reports that nftables cleanup requires Linux.
//
// Example:
//
//	On darwin/arm64, returns ErrUnsupportedPlatform.
func ClearFaultTable(_ string) error {
	return ErrUnsupportedPlatform
}

// ReadLink returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: harness > preflight > [host]
//
// What it does:
//  1. Reports that SIOCETHTOOL queries require Linux.
//
// Example:
//
//	On darwin/arm64, returns empty LinkInfo and
//	ErrUnsupportedPlatform.
func ReadLink(_ string, _ string) (LinkInfo, error) {
	return LinkInfo{}, ErrUnsupportedPlatform
}

// ReadPortStats returns ErrUnsupportedPlatform on non-Linux hosts.
//
// Callstack: harness > preflight > [host]
//
// What it does:
//  1. Reports that interface stats require Linux.
//
// Example:
//
//	On darwin/arm64, returns empty PortStats and
//	ErrUnsupportedPlatform.
func ReadPortStats(_ string, _ string) (PortStats, error) {
	return PortStats{}, ErrUnsupportedPlatform
}
