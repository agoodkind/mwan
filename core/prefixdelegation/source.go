package prefixdelegation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
)

// Source reads the current DHCPv6-PD delegated
// prefix for an interface.
type Source interface {
	// Prefix returns the current DHCPv6-PD
	// delegated prefix for iface. ok is false
	// when no source can discover a prefix.
	Prefix(ctx context.Context, iface string) (prefix netip.Prefix, ok bool, err error)
}

// PrefixProbe looks up a delegated IPv6 prefix
// for an interface using an external backend.
type PrefixProbe func(ctx context.Context, iface string) (netip.Prefix, bool, error)

// DefaultSource reads delegated prefix state
// through an injected route lookup probe.
type DefaultSource struct {
	log         *slog.Logger
	routeLookup PrefixProbe
}

var (
	errIfaceEmpty         = errors.New("iface is empty")
	errIfaceContainsSlash = errors.New("iface contains slash")
	errIfaceContainsNUL   = errors.New("iface contains NUL")
	errRouteLookupNil     = errors.New("route lookup probe is nil")
)

// New returns the default delegated-prefix
// observer backed by an injected route lookup
// probe.
//
// Callstack: start > runtime > [prefixdelegation]
//
// Called by:
//
//	runtime setup when building AssignmentSource
//	fallback for externally managed links.
//
// What it does:
//  1. Defaults a nil logger to [slog.Default].
//  2. Stores routeLookup for kernel route
//     probes during Prefix lookups.
//
// Example:
//
//	Daemon startup passes the netlink backend
//	probe so DefaultSource queries kernel DHCPv6
//	routes for enwan0.
func New(log *slog.Logger, routeLookup PrefixProbe) *DefaultSource {
	if log == nil {
		log = slog.Default()
	}

	return &DefaultSource{
		log:         log,
		routeLookup: routeLookup,
	}
}

// Prefix returns the first delegated prefix
// found for iface.
//
// Callstack: reconcile > nptv6 > prefixdelegation
//
// Called by:
//
//	AssignmentSource.Prefix (assignment.go)
//
// Calls:
//
//	Interface name validation and the injected
//	route lookup probe.
//
// What it does:
//  1. Rejects empty, slash-containing, or
//     NUL-containing interface names.
//  2. Rejects a nil route lookup probe.
//  3. Runs the injected probe and wraps probe
//     errors with the kernel_route source name.
//
// Example:
//
//	A lookup for externally managed link enwan0
//	queries kernel DHCPv6 routes for a prefix.
func (s *DefaultSource) Prefix(
	ctx context.Context,
	iface string,
) (netip.Prefix, bool, error) {
	log := s.log
	if log == nil {
		log = slog.Default()
	}

	if err := validateIface(iface); err != nil {
		log.WarnContext(ctx, "pd: invalid iface", "iface", iface, "err", err)

		return netip.Prefix{}, false, err
	}

	if s.routeLookup == nil {
		log.WarnContext(ctx, "pd: route lookup probe is nil", "iface", iface)

		return netip.Prefix{}, false, errRouteLookupNil
	}

	probes := []struct {
		name string
		run  PrefixProbe
	}{
		{name: "kernel_route", run: s.routeLookup},
	}

	sourceErrors := make([]error, 0, len(probes))
	for _, probe := range probes {
		prefix, found, err := probe.run(ctx, iface)
		if err != nil {
			sourceErrors = append(sourceErrors, fmt.Errorf("%s: %w", probe.name, err))

			continue
		}

		if !found {
			continue
		}

		return prefix, true, nil
	}

	if len(sourceErrors) == 0 {
		return netip.Prefix{}, false, nil
	}

	err := fmt.Errorf("pd prefix sources failed for %s: %w", iface, errors.Join(sourceErrors...))
	log.WarnContext(ctx, "pd: prefix sources failed", "iface", iface, "err", err)

	return netip.Prefix{}, false, err
}

func validateIface(iface string) error {
	if iface == "" {
		return errIfaceEmpty
	}

	if strings.Contains(iface, "/") {
		slog.Warn("pd: iface contains slash", "iface", iface, "err", errIfaceContainsSlash)

		return fmt.Errorf("%w: %q", errIfaceContainsSlash, iface)
	}

	if strings.ContainsRune(iface, '\x00') {
		slog.Warn("pd: iface contains NUL", "iface", iface, "err", errIfaceContainsNUL)

		return fmt.Errorf("%w: %q", errIfaceContainsNUL, iface)
	}

	return nil
}
