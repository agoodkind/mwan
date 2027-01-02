// Package prefixdelegation discovers the live
// DHCPv6-PD delegated prefix for a WAN interface.
//
// Consumers such as the NPTv6 module query Source
// during reconciliation to map internal ULA
// prefixes to the current ISP-delegated IPv6
// prefix.
//
// Example:
//
//	When uplink wan0 receives 2001:db8:abcd::/56
//	via DHCPv6-PD, Source returns that prefix so
//	the NPTv6 module can translate fd00:10::/56
//	traffic leaving wan0.
package prefixdelegation
