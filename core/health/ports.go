package health

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var (
	// ErrModuleDisabled indicates health probing has no
	// configured WANs or recurring observations.
	ErrModuleDisabled = errors.New("health: module disabled")
	// ErrReloadSettings indicates a SIGHUP reload changed
	// a restart-only health setting.
	ErrReloadSettings = errors.New("health: reload settings rejected")
)

// ProbeClient executes ICMP and HTTP health probes on
// one named network interface.
type ProbeClient interface {
	Ping4(
		ctx context.Context,
		iface string,
		target netip.Addr,
		timeout time.Duration,
	) (time.Duration, error)
	Ping6(
		ctx context.Context,
		iface string,
		target netip.Addr,
		timeout time.Duration,
	) (time.Duration, error)
	HTTPCheck4(
		ctx context.Context,
		iface string,
		url string,
		timeout time.Duration,
	) (int, error)
	HTTPCheck6(
		ctx context.Context,
		iface string,
		url string,
		timeout time.Duration,
	) (int, error)
}

// LinkAddr represents one IP address on an interface
// with its Linux DAD readiness flags.
type LinkAddr struct {
	IP        netip.Addr
	Tentative bool
	DADFailed bool
}

// LinkSnapshot captures the existence, oper state, and
// addresses of one network interface.
type LinkSnapshot struct {
	Exists    bool
	Up        bool
	LookupErr bool
	Addrs     []LinkAddr
}

// LinkStateReader inspects kernel interface link state
// and configured IP addresses.
type LinkStateReader interface {
	ReadLink(iface string) LinkSnapshot
}

// LinkStateReaderFunc adapts a function to
// LinkStateReader.
type LinkStateReaderFunc func(iface string) LinkSnapshot

// ReadLink reads interface state through f.
//
// Callstack: health > readiness > [link reader]
//
// Called by:
//
//	Module.checkInterfaceReady (readiness.go)
//
// What it does:
//  1. Calls the wrapped function to return a
//     LinkSnapshot for iface.
//
// Example:
//
//	Unit tests pass LinkStateReaderFunc to simulate
//	tentative or missing addresses in memory.
func (f LinkStateReaderFunc) ReadLink(iface string) LinkSnapshot {
	return f(iface)
}
