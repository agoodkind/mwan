package pd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
)

// Source reads the current DHCPv6-PD delegated prefix for an interface.
type Source interface {
	// Prefix returns the current DHCPv6-PD delegated prefix for iface.
	// ok is false when no source can discover a prefix.
	Prefix(ctx context.Context, iface string) (prefix netip.Prefix, ok bool, err error)
}

type commandRunner func(
	ctx context.Context,
	log *slog.Logger,
	name string,
	args []string,
) ([]byte, error)

type prefixProbe func(ctx context.Context, iface string) (netip.Prefix, bool, error)

// DefaultSource reads the current systemd-networkd and kernel state.
type DefaultSource struct {
	log        *slog.Logger
	runCommand commandRunner
}

var (
	errIfaceEmpty         = errors.New("iface is empty")
	errIfaceContainsSlash = errors.New("iface contains slash")
	errIfaceContainsNUL   = errors.New("iface contains NUL")
)

// New returns the default delegated-prefix observer backed by D-Bus,
// networkctl, and kernel DHCPv6 routes.
//
// Runtime initialization calls New when constructing the AssignmentSource
// fallback for networkd-managed links. Passing a nil log defaults to
// [slog.Default].
//
// Example:
//
//	When querying link enatt0 fails over D-Bus, DefaultSource falls back to
//	networkctl and then to kernel DHCPv6 routes.
func New(log *slog.Logger) *DefaultSource {
	if log == nil {
		log = slog.Default()
	}

	return &DefaultSource{
		log:        log,
		runCommand: runCommandOutput,
	}
}

// Prefix returns the first delegated prefix found for iface.
//
// Fallback callers invoke Prefix on DefaultSource to query D-Bus, networkctl,
// and kernel DHCPv6 routes in order. It validates iface before probing and
// returns the first discovered prefix or joins probe errors when none succeed.
//
// Example:
//
//	A lookup for networkd-managed link enatt0 queries D-Bus first, then
//	tries networkctl and kernel DHCPv6 routes if D-Bus returns an error.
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

	probes := []struct {
		name string
		run  prefixProbe
	}{
		{name: "networkd_dbus", run: s.prefixFromNetworkdDBus},
		{name: "networkctl", run: s.prefixFromNetworkctl},
		{name: "kernel_route", run: s.prefixFromKernelRoutes},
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
