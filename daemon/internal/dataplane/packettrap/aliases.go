// Package packettrap compiles OpenFlow rules and reconciles Linux eBPF
// handlers for NPTv6 ICMPv6 error packet traps.
package packettrap

import (
	"goodkind.io/mwan/core/firewall"
	"goodkind.io/mwan/core/ovsconfig"
	coretrap "goodkind.io/mwan/core/packettrap"
)

type (
	// FailurePolicy defines how a trap handles translation failures.
	FailurePolicy = coretrap.FailurePolicy
	// MatchSpec declares the packet class diverted by a trap.
	MatchSpec = coretrap.MatchSpec
	// HandlerSpec identifies the Linux eBPF handler for a trap.
	HandlerSpec = coretrap.HandlerSpec
	// Trap describes one active ICMPv6 error packet trap.
	Trap = coretrap.Trap
)

const (
	// ICMPv6ErrorTrapName prefixes ICMPv6 error trap identifiers.
	ICMPv6ErrorTrapName = coretrap.ICMPv6ErrorTrapName
	// ICMPv6ErrorTrapReason explains why ICMPv6 errors use a trap.
	ICMPv6ErrorTrapReason = coretrap.ICMPv6ErrorTrapReason
	// ICMPv6ErrorHandler identifies the eBPF translator handler.
	ICMPv6ErrorHandler = coretrap.ICMPv6ErrorHandler
	// FailurePolicyDropCountAlert drops, counts, and alerts on failure.
	FailurePolicyDropCountAlert = coretrap.FailurePolicyDropCountAlert
	// MeterIDBase is the first OpenFlow meter ID for packet traps.
	MeterIDBase = coretrap.MeterIDBase
	// MeterIDLimit is the exclusive upper bound for trap meter IDs.
	MeterIDLimit = coretrap.MeterIDLimit
	// ReturnVLANBase is the highest VLAN ID for trap return tags.
	ReturnVLANBase = coretrap.ReturnVLANBase
	// ReturnPriority is the table-0 priority for trap return packets.
	ReturnPriority = coretrap.ReturnPriority
	// InterceptPriority is the NPT entry priority for trapped errors.
	InterceptPriority = coretrap.InterceptPriority
	// DirectionOutbound identifies LAN-to-WAN traffic.
	DirectionOutbound = coretrap.DirectionOutbound
	// DirectionInbound identifies WAN-to-LAN traffic.
	DirectionInbound = coretrap.DirectionInbound
)

// ICMPv6ErrorTypes lists RFC 4443 ICMPv6 error message
// types diverted to the Linux NPTv6 eBPF handler.
var ICMPv6ErrorTypes = coretrap.ICMPv6ErrorTypes

// IsManagedMeterID reports whether meterID falls in
// the packet-trap meter range.
//
// It checks whether meterID is within [1000, 2000).
//
// Example return value for meter ID 1000:
//
//	true
func IsManagedMeterID(meterID uint32) bool {
	return coretrap.IsManagedMeterID(meterID)
}

// ActiveTraps derives active packet traps from cfg.
//
// It returns one Trap per NPTv6 connection with a
// configured Linux trap interface pair.
//
// Example trap list:
//
//	[{"connection": "wan-a", "meter_id": 1000}]
func ActiveTraps(cfg ovsconfig.Config) []Trap {
	return coretrap.ActiveTraps(cfg)
}

// ApplyBaselinePermits appends firewall transport
// permits for traps onto baseline.
//
// It adds IPv6 icmpv6 permits for each trap port.
//
// Example trap interfaces permitted:
//
//	["pc-trap48-e", "pc-trap48-i"]
func ApplyBaselinePermits(baseline *firewall.BaselineConfig, traps []Trap) {
	coretrap.ApplyBaselinePermits(baseline, traps)
}

// ApplyConfigPermits appends firewall transport
// permits for traps onto cfg.
//
// It adds IPv6 icmpv6 permits for each trap port
// before nftables ruleset compilation.
//
// Example trap interfaces permitted:
//
//	["pc-trap48-e", "pc-trap48-i"]
func ApplyConfigPermits(cfg *firewall.Config, traps []Trap) {
	coretrap.ApplyConfigPermits(cfg, traps)
}
