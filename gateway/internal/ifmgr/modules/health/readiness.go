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
//	provider interface enatt0 has non-tentative fe80::1 -> IPv6 probes run
//	required underlay0 has tentative 2001:db8::2 -> probes wait for DAD

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/internal/netif"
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

func (m *Module) setDefaultProbes() {
	if m.probeV4 == nil {
		m.probeV4 = netif.Ping4
	}

	if m.probeV6 == nil {
		m.probeV6 = netif.Ping6
	}

	if m.probeHTTP6 == nil {
		m.probeHTTP6 = netif.HTTPCheck6
	}

	if m.probeHTTP4 == nil {
		m.probeHTTP4 = netif.HTTPCheck4
	}

	if m.checkInterfaceReady == nil {
		m.checkInterfaceReady = checkLinuxInterfaceReady
	}
}

func (m *Module) checker() interfaceReadinessFunc {
	if m.checkInterfaceReady != nil {
		return m.checkInterfaceReady
	}

	return checkLinuxInterfaceReady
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

func checkLinuxInterfaceReady(iface string, require addressRequirement) (bool, string) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false, "interface missing"
	}

	attrs := link.Attrs()
	if attrs == nil || !linkStateUp(attrs) {
		return false, "link not up"
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return false, "address lookup failed"
	}

	return addressesReady(addrs, require)
}

func linkStateUp(attrs *netlink.LinkAttrs) bool {
	if attrs.Flags&net.FlagUp == 0 || attrs.RawFlags&unix.IFF_LOWER_UP == 0 {
		return false
	}

	switch attrs.OperState {
	case netlink.OperUp, netlink.OperUnknown:
		return true
	default:
		return false
	}
}

// addressesReady evaluates candidate source addresses under RFC 4862
// section 5.4 and RFC 6724 section 5. An address family is ready when at
// least one address passes duplicate address detection and matches scope.
func addressesReady(addrs []netlink.Addr, require addressRequirement) (bool, string) {
	sawTentative := false

	for _, addr := range addrs {
		ipAddr, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}

		ipAddr = ipAddr.Unmap()
		if !ipAddr.IsValid() || ipAddr.IsUnspecified() || ipAddr.IsLoopback() ||
			ipAddr.IsLinkLocalMulticast() || ipAddr.IsMulticast() {
			continue
		}

		if !addressMatchesScope(ipAddr, require) {
			continue
		}

		if addr.Flags&unix.IFA_F_DADFAILED != 0 {
			continue
		}

		if addr.Flags&unix.IFA_F_TENTATIVE != 0 {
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
