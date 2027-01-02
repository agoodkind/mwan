package health

// Health probes run for a provider address family after the provider
// interface and every required interface exist, report link up, and pass
// address checks. Every interface in RequiredInterfaces requires an active
// IPv4 or IPv6 address outside link-local prefixes. On the provider
// interface itself, any active IPv6 unicast address satisfies IPv6
// readiness, including fe80::/10. RFC 7084 requirement WAA-9 and RFC 6724
// section 4 require a router to borrow a global source address from
// another interface when the outgoing WAN interface only has fe80::.
//
// Example:
//
//	provider interface enwan0 has non-tentative fe80::1 -> IPv6 probes run
//	required underlay0 has tentative 2001:db8::2 -> probes wait for DAD

import (
	"context"
	"log/slog"
	"net/netip"
	"time"
)

var ipv6LinkLocalPrefix = netip.MustParsePrefix("fe80::/10")

type addressRequirement uint8

const (
	requireAnyAddress addressRequirement = iota
	requireIPv4Address
	requireIPv4LinkLocalAddress
	requireIPv6Address
)

type interfaceReadinessFunc func(iface string, require addressRequirement) (bool, string)

type familyProbeTimes struct {
	v4 time.Time
	v6 time.Time
}

type familyReadinessPlan struct {
	v6Ready  bool
	v4Ready  bool
	v6Active bool
	v4Active bool
}

func (m *Module) checker() interfaceReadinessFunc {
	if m.checkInterfaceReady != nil {
		return m.checkInterfaceReady
	}

	if m.deps.LinkState != nil {
		return func(iface string, require addressRequirement) (bool, string) {
			return evaluateLinkSnapshot(m.deps.LinkState.ReadLink(iface), require)
		}
	}

	return func(string, addressRequirement) (bool, string) {
		return false, "link state reader unavailable"
	}
}

func (m *Module) requiredInterfacesReady(ctx context.Context, wan WAN, log *slog.Logger) bool {
	checker := m.checker()
	seen := map[string]bool{wan.Iface: true}

	for _, iface := range wan.RequiredInterfaces {
		if seen[iface] {
			continue
		}

		seen[iface] = true
		ready, reason := checker(iface, requireAnyAddress)
		if !ready {
			log.DebugContext(
				ctx,
				"health: delaying probe until required interface is ready",
				"wan",
				wan.Key(),
				"iface",
				iface,
				"reason",
				reason,
			)

			return false
		}
	}

	return true
}

func (m *Module) wanFamilyReady(
	ctx context.Context,
	wan WAN,
	require addressRequirement,
	log *slog.Logger,
) bool {
	ready, reason := m.checker()(wan.Iface, require)
	if !ready {
		log.DebugContext(
			ctx,
			"health: delaying probe until interface is ready",
			"wan",
			wan.Key(),
			"iface",
			wan.Iface,
			"reason",
			reason,
		)

		return false
	}

	return true
}

func (wan WAN) ipv4AddressRequirement(cfg Config) addressRequirement {
	if len(wan.httpURLs(cfg)) > 0 {
		return requireIPv4Address
	}

	for _, target := range wan.targetsV4(cfg) {
		unmapped := target.Unmap()
		if !unmapped.IsLinkLocalUnicast() {
			return requireIPv4Address
		}
	}

	return requireIPv4LinkLocalAddress
}

func evaluateLinkSnapshot(snap LinkSnapshot, require addressRequirement) (bool, string) {
	if !snap.Exists {
		return false, "interface missing"
	}

	if !snap.Up {
		return false, "link not up"
	}

	if snap.LookupErr {
		return false, "address lookup failed"
	}

	return addressesReady(snap.Addrs, require)
}

// addressesReady evaluates candidate source addresses under RFC 4862
// section 5.4 and RFC 6724 section 5. An address family is ready when at
// least one address passes duplicate address detection and matches scope.
func addressesReady(addrs []LinkAddr, require addressRequirement) (bool, string) {
	sawTentative := false

	for _, addr := range addrs {
		ipAddr := addr.IP.Unmap()
		if !ipAddr.IsValid() || ipAddr.IsUnspecified() || ipAddr.IsLoopback() ||
			ipAddr.IsLinkLocalMulticast() || ipAddr.IsMulticast() {
			continue
		}

		if !addressMatchesScope(ipAddr, require) {
			continue
		}

		if addr.DADFailed {
			continue
		}

		if addr.Tentative {
			sawTentative = true

			continue
		}

		return true, ""
	}

	if sawTentative {
		return false, "tentative address present"
	}

	return false, missingAddressReason(require)
}

// addressMatchesScope checks address scope for a provider or required
// interface. For requireIPv6Address on a provider interface, IPv6 probes
// bind the outgoing socket with SO_BINDTODEVICE. Under RFC 7084
// requirement WAA-9 and RFC 6724 section 4, Linux uses a global source
// address from another interface when the WAN interface only has fe80::/10.
func addressMatchesScope(ipAddr netip.Addr, require addressRequirement) bool {
	switch require {
	case requireIPv4Address:
		return ipAddr.Is4() && !ipAddr.IsLinkLocalUnicast()
	case requireIPv4LinkLocalAddress:
		return ipAddr.Is4()
	case requireIPv6Address:
		return ipAddr.Is6()
	case requireAnyAddress:
		if ipAddr.Is4() {
			return !ipAddr.IsLinkLocalUnicast()
		}

		return ipAddr.Is6() && !ipv6LinkLocalPrefix.Contains(ipAddr)
	}

	return false
}

func missingAddressReason(require addressRequirement) string {
	switch require {
	case requireIPv4Address, requireIPv4LinkLocalAddress:
		return "missing ready IPv4 address"
	case requireIPv6Address:
		return "missing ready IPv6 address"
	case requireAnyAddress:
		return "missing ready IP address"
	}

	return "missing ready IP address"
}

func (m *Module) planWANReadiness(
	ctx context.Context,
	cfg Config,
	wan WAN,
	current wanStatus,
	families familyStatuses,
	log *slog.Logger,
) familyReadinessPlan {
	v6Configured := len(wan.targetsV6(cfg)) > 0
	v4Configured := len(wan.targetsV4(cfg)) > 0

	var v6Ready, v4Ready bool
	if m.requiredInterfacesReady(ctx, wan, log) {
		if v6Configured {
			v6Ready = m.wanFamilyReady(ctx, wan, requireIPv6Address, log)
		}

		if v4Configured {
			v4Ready = m.wanFamilyReady(ctx, wan, wan.ipv4AddressRequirement(cfg), log)
		}
	}

	wanKnown := current.State.Valid() && current.State != StateUnknown
	v6Known := (families.v6.State.Valid() && families.v6.State != StateUnknown) ||
		(!v6Ready && !v4Ready && wanKnown)
	v4Known := (families.v4.State.Valid() && families.v4.State != StateUnknown) ||
		(!v6Ready && !v4Ready && wanKnown)

	return familyReadinessPlan{
		v6Ready:  v6Ready,
		v4Ready:  v4Ready,
		v6Active: v6Configured && (v6Ready || v6Known),
		v4Active: v4Configured && (v4Ready || v4Known),
	}
}

func (m *Module) wanNeedsUnknownProbe(
	ctx context.Context,
	cfg Config,
	wan WAN,
	status wanStatus,
	statusPresent bool,
	families familyStatuses,
	lastWANProbe time.Time,
	lastFamily familyProbeTimes,
	now time.Time,
	log *slog.Logger,
) bool {
	if !statusPresent {
		return false
	}

	v6Unknown := len(wan.targetsV6(cfg)) > 0 &&
		(!families.v6.State.Valid() || families.v6.State == StateUnknown)
	v4Unknown := len(wan.targetsV4(cfg)) > 0 &&
		(!families.v4.State.Valid() || families.v4.State == StateUnknown)
	wanUnknown := status.State == StateUnknown
	if !wanUnknown && !v6Unknown && !v4Unknown {
		return false
	}

	interval := wan.checkInterval(cfg)
	requiredChecked := false
	requiredReady := false
	checkRequired := func() bool {
		if !requiredChecked {
			requiredChecked = true
			requiredReady = m.requiredInterfacesReady(ctx, wan, log)
		}

		return requiredReady
	}

	if v6Unknown {
		if lastFamily.v6.IsZero() {
			if checkRequired() &&
				m.wanFamilyReady(ctx, wan, requireIPv6Address, log) {
				return true
			}
		} else if now.Sub(lastFamily.v6) >= interval {
			return true
		}
	}

	if v4Unknown {
		if lastFamily.v4.IsZero() {
			if checkRequired() &&
				m.wanFamilyReady(ctx, wan, wan.ipv4AddressRequirement(cfg), log) {
				return true
			}
		} else if now.Sub(lastFamily.v4) >= interval {
			return true
		}
	}

	if wanUnknown && !v6Unknown && !v4Unknown && !lastWANProbe.IsZero() {
		return now.Sub(lastWANProbe) >= interval
	}

	return false
}
