// Package packettrap declares exception-path packet traps that divert
// traffic OpenFlow cannot rewrite in hardware or software to Linux eBPF
// handlers, then return translated packets to OpenFlow for egress forwarding.
//
// OpenFlow set-field actions can rewrite outer IPv6 headers for RFC 6296
// prefix translation, but cannot rewrite quoted IPv6 headers embedded inside
// ICMPv6 error payloads (types 1 through 4). A packet trap intercepts those
// ICMPv6 error packets through a rate-limited OpenFlow meter, sends them to
// the connection's configured Linux trap veth pair where the existing NPTv6
// eBPF translator runs translate_icmp_error, and returns the translated
// packet to OpenFlow table 0 to execute the original egress actions.
//
// Example:
//
//	An inbound ICMPv6 Packet Too Big (type 2) quoting 2001:db8:1::10 hits the
//	wan-48 trap rule, passes meter 1000, crosses pc-trap48-i -> pc-trap48-e
//	where tc/ingress npt_ingress translates both outer and quoted addresses
//	to fd01:203:405::10, and returns to OVS to exit pc-lan.
package packettrap

import (
	"net/netip"
	"slices"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

// FailurePolicy defines how a trap behaves when its handler cannot translate
// or attach cleanly.
type FailurePolicy string

const (
	// ICMPv6ErrorTrapName prefixes active ICMPv6 error NPTv6 trap identifiers.
	ICMPv6ErrorTrapName = "nptv6-icmpv6-error"
	// ICMPv6ErrorTrapReason explains why ICMPv6 errors require a Linux trap.
	ICMPv6ErrorTrapReason = "OpenFlow cannot edit an embedded IPv6 header inside ICMPv6 error payloads"
	// ICMPv6ErrorHandler names the existing eBPF translator handler.
	ICMPv6ErrorHandler = "npt/bpf.Translator (translate_icmp_error)"
	// FailurePolicyDropCountAlert drops failed packets, counts them, and alerts.
	FailurePolicyDropCountAlert FailurePolicy = "drop-count-alert"

	// MeterIDBase is the first OpenFlow meter ID reserved for packet traps.
	MeterIDBase uint32 = 1000
	// MeterIDLimit is the exclusive upper bound of trap-managed meter IDs.
	MeterIDLimit uint32 = 2000

	// ReturnVLANBase is the highest 802.1Q VLAN ID reserved for trap return tags.
	ReturnVLANBase uint16 = 4094
	// ReturnPriority is the table-0 priority for trap return packets.
	ReturnPriority uint16 = 65000
	// InterceptPriority is the NPT entry table priority for trapped ICMPv6 errors.
	InterceptPriority uint16 = 200

	// DirectionOutbound identifies LAN-to-WAN traffic (internal -> external).
	DirectionOutbound = "outbound"
	// DirectionInbound identifies WAN-to-LAN traffic (external -> internal).
	DirectionInbound = "inbound"
)

// ICMPv6ErrorTypes lists the four RFC 4443 ICMPv6 error message types that
// embed a quoted IPv6 packet requiring prefix translation.
var ICMPv6ErrorTypes = []uint8{1, 2, 3, 4}

// MatchSpec declares the packet class diverted by a trap.
type MatchSpec struct {
	Protocol       string
	ICMPv6Types    []uint8
	Connection     string
	InternalPrefix netip.Prefix
	ExternalPrefix netip.Prefix
	Directions     []string
}

// HandlerSpec identifies the Linux eBPF handler and its configured OVS trap
// veth port pair.
type HandlerSpec struct {
	Name        string
	EgressPort  string
	IngressPort string
}

// Trap is the single declarative specification from which OVS OpenFlow rules,
// OpenFlow meters, Linux eBPF attachments, firewall permissions, and status
// counters are derived.
type Trap struct {
	Name          string
	Connection    string
	Match         MatchSpec
	Handler       HandlerSpec
	Reason        string
	Condition     func(ovsconfig.Config) bool
	RateLimitPPS  uint32
	FailurePolicy FailurePolicy
	MeterID       uint32
}

// IsManagedMeterID reports whether meterID falls in the range owned by mwan
// packet traps.
//
// Example:
//
//	Input:  1000 -> true; 50 -> false
func IsManagedMeterID(meterID uint32) bool {
	return meterID >= MeterIDBase && meterID < MeterIDLimit
}

// ICMPv6ErrorCondition reports whether an OVS configuration enables ICMPv6
// error packet traps.
//
// Example:
//
//	Returns true when OVS has packet-trap with a positive rate limit and at
//	least one configured NPTv6 mapping.
func ICMPv6ErrorCondition(cfg ovsconfig.Config) bool {
	return cfg.PacketTrap != nil &&
		cfg.PacketTrap.RateLimitPPS > 0 &&
		len(cfg.PacketTrap.Ports) > 0 &&
		cfg.OpenFlow != nil &&
		len(cfg.OpenFlow.Mappings) > 0
}

// ActiveTraps derives the active Trap declarations from an OVS configuration.
//
// Traps are returned in deterministic connection-ID order so OpenFlow meter
// IDs remain stable across reconciliations. Connections whose external prefix
// is not yet known (for example, pending DHCPv6-PD delegation) are omitted
// until a valid external prefix is bound.
//
// Example:
//
//	Input:  OVS config with wan-48 and wan-56 NPTv6 mappings and trap ports
//	Output: two active Traps with MeterID 1000 (wan-48) and 1001 (wan-56)
func ActiveTraps(cfg ovsconfig.Config) []Trap {
	if !ICMPv6ErrorCondition(cfg) {
		return nil
	}

	ports := slices.Clone(cfg.PacketTrap.Ports)
	slices.SortFunc(
		ports,
		func(left, right ovsconfig.PacketTrapPort) int {
			return strings.Compare(left.Connection, right.Connection)
		},
	)

	traps := make([]Trap, 0, len(ports))
	for index, port := range ports {
		mapping, ok := cfg.OpenFlow.Mappings[port.Connection]
		if !ok || !mapping.InternalPrefix.IsValid() || !mapping.ExternalPrefix.IsValid() {
			continue
		}

		traps = append(
			traps,
			Trap{
				Name:       ICMPv6ErrorTrapName + ":" + port.Connection,
				Connection: port.Connection,
				Match: MatchSpec{
					Protocol:       "icmp6",
					ICMPv6Types:    slices.Clone(ICMPv6ErrorTypes),
					Connection:     port.Connection,
					InternalPrefix: mapping.InternalPrefix,
					ExternalPrefix: mapping.ExternalPrefix,
					Directions:     []string{DirectionOutbound, DirectionInbound},
				},
				Handler: HandlerSpec{
					Name:        ICMPv6ErrorHandler,
					EgressPort:  port.EgressPort,
					IngressPort: port.IngressPort,
				},
				Reason:        ICMPv6ErrorTrapReason,
				Condition:     ICMPv6ErrorCondition,
				RateLimitPPS:  cfg.PacketTrap.RateLimitPPS,
				FailurePolicy: FailurePolicyDropCountAlert,
				MeterID:       MeterIDBase + uint32(index),
			},
		)
	}

	return traps
}
