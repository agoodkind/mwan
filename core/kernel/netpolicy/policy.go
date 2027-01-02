// Package netpolicy provides pure-Go helpers for
// per-link kernel sysctl planning, link identity
// matching, lease recovery math, resource record
// keys, and probe initialization errors.
package netpolicy

import (
	"sort"
	"strconv"

	"goodkind.io/mwan/core/interfaceintent"
)

const (
	// FamilyIPv4 selects the IPv4 sysctl namespace.
	FamilyIPv4 = "ipv4"
	// FamilyIPv6 selects the IPv6 sysctl namespace.
	FamilyIPv6 = "ipv6"
	// SysctlLeafAcceptRA is the IPv6 accept_ra leaf.
	SysctlLeafAcceptRA = "accept_ra"
	// SysctlLeafAddrGenMode is the IPv6
	// addr_gen_mode leaf.
	SysctlLeafAddrGenMode = "addr_gen_mode"
	// AddrGenModeEUI64 selects EUI-64 link-local
	// address generation in Linux IPv6.
	AddrGenModeEUI64 = "0"
	// ARPIgnoreIncomingInterface restricts ARP
	// replies to addresses on the receiving link.
	ARPIgnoreIncomingInterface = "1"
	// RestoreOrderEarly runs before generic leaves.
	RestoreOrderEarly = 0
	// RestoreOrderMiddle runs for generic leaves.
	RestoreOrderMiddle = 1
	// RestoreOrderLate runs after generic leaves.
	RestoreOrderLate = 2
)

// Setting represents one desired per-link sysctl
// tunable value.
type Setting struct {
	Family string
	Leaf   string
	Value  string
}

// Field records one journaled per-link sysctl
// tunable managed on a single kernel boot.
type Field struct {
	ConnectionID string  `json:"connection_id"`
	LinkIndex    int     `json:"link_index"`
	LinkIdentity string  `json:"link_identity"`
	Family       string  `json:"family"`
	Leaf         string  `json:"leaf"`
	Original     string  `json:"original"`
	Pending      *string `json:"pending,omitempty"`
	Verified     *string `json:"verified,omitempty"`
}

// Journal stores per-link sysctl records for one
// kernel boot ID.
type Journal struct {
	BootID string  `json:"boot_id"`
	Fields []Field `json:"fields"`
}

// FieldKey builds the unique key for a journaled
// connection sysctl field.
//
// Callstack: netpolicy > [FieldKey]
//
// Called by:
//
//	OwnedKernelPolicyReconciler in the netlink backend.
//
// What it does:
//  1. Joins connection ID, address family, and
//     sysctl leaf with slashes.
//
// Example:
//
//	("wan0", "ipv6", "accept_ra") returns
//	"wan0/ipv6/accept_ra".
func FieldKey(
	connectionID string,
	family string,
	leaf string,
) string {
	return connectionID + "/" + family + "/" + leaf
}

// SysctlKey builds the dotted sysctl path for a
// link tunable.
//
// Callstack: netpolicy > [SysctlKey]
//
// Called by:
//
//	OwnedKernelPolicyReconciler in the netlink backend.
//
// What it does:
//  1. Formats "net.<family>.conf.<link>.<leaf>".
//
// Example:
//
//	("ipv6", "enwan0", "accept_ra") returns
//	"net.ipv6.conf.enwan0.accept_ra".
func SysctlKey(
	family string,
	linkName string,
	leaf string,
) string {
	return "net." + family + ".conf." + linkName + "." + leaf
}

// JournalForBoot resets journal when bootID differs
// from the recorded boot ID.
//
// Callstack: startup > kernel policy > [JournalForBoot]
//
// Called by:
//
//	Kernel policy journal loader during startup.
//
// What it does:
//  1. Returns a fresh empty journal with bootID
//     when the stored boot ID does not match.
//  2. Returns journal unchanged on the same boot.
//
// Example:
//
//	After a host reboot, stale pre-reboot fields
//	are discarded without changing live sysctls.
func JournalForBoot(
	journal Journal,
	bootID string,
) Journal {
	if journal.BootID != bootID {
		return Journal{BootID: bootID, Fields: nil}
	}

	return journal
}

// SettingsForConnection plans ordered per-link
// sysctl settings for one connection intent.
//
// Callstack: reconcile > [SettingsForConnection]
//
// Called by:
//
//	OwnedKernelPolicyReconciler in the netlink backend.
//
// Calls:
//
//	BoolString and ipv6Settings in this package.
//
// What it does:
//  1. Always sets IPv4 arp_ignore=1 so Linux does
//     not answer ARP for another link's address.
//  2. Places IPv6 addr_gen_mode=0 before accept_ra,
//     autoconf, and accept_ra_defrtr so EUI-64
//     link-local addresses exist before Router
//     Solicitations and DHCPv6 bind.
//  3. Places accept_ra=2 last when enabled so RA
//     processing starts after dependent flags.
//
// Example:
//
//	An IPv6 WAN connection with AcceptRA=true
//	gets addr_gen_mode=0 before accept_ra=2.
func SettingsForConnection(
	connection interfaceintent.Connection,
) []Setting {
	settings := []Setting{
		{
			Family: FamilyIPv4,
			Leaf:   "arp_ignore",
			Value:  ARPIgnoreIncomingInterface,
		},
	}
	if connection.IPv4 != nil &&
		connection.IPv4.Forwarding != nil {
		settings = append(
			settings,
			Setting{
				Family: FamilyIPv4,
				Leaf:   "forwarding",
				Value:  BoolString(*connection.IPv4.Forwarding),
			},
		)
	}

	if connection.IPv6 == nil {
		return settings
	}

	return append(settings, ipv6Settings(connection.IPv6)...)
}

func ipv6Settings(ipv6 *interfaceintent.IPv6) []Setting {
	settings := []Setting{
		{
			Family: FamilyIPv6,
			Leaf:   SysctlLeafAddrGenMode,
			Value:  AddrGenModeEUI64,
		},
	}

	if ipv6.AcceptRA != nil && !*ipv6.AcceptRA {
		settings = append(
			settings,
			Setting{
				Family: FamilyIPv6,
				Leaf:   SysctlLeafAcceptRA,
				Value:  "0",
			},
		)
	}

	if ipv6.AutoConf != nil || ipv6.AcceptRA != nil {
		value := ipv6.AcceptRA != nil && *ipv6.AcceptRA
		if ipv6.AutoConf != nil {
			value = *ipv6.AutoConf
		}

		settings = append(
			settings,
			Setting{
				Family: FamilyIPv6,
				Leaf:   "autoconf",
				Value:  BoolString(value),
			},
		)
	}

	if ipv6.AcceptRADefaultRoute != nil ||
		ipv6.AcceptRA != nil {
		value := ipv6.AcceptRA != nil && *ipv6.AcceptRA
		if ipv6.AcceptRADefaultRoute != nil {
			value = *ipv6.AcceptRADefaultRoute
		}

		settings = append(
			settings,
			Setting{
				Family: FamilyIPv6,
				Leaf:   "accept_ra_defrtr",
				Value:  BoolString(value),
			},
		)
	}

	if ipv6.RouteMetric != nil && !ipv6.Gateway.IsValid() {
		settings = append(
			settings,
			Setting{
				Family: FamilyIPv6,
				Leaf:   "ra_defrtr_metric",
				Value:  strconv.FormatUint(uint64(*ipv6.RouteMetric), 10),
			},
		)
	}

	if ipv6.Forwarding != nil {
		settings = append(
			settings,
			Setting{
				Family: FamilyIPv6,
				Leaf:   "forwarding",
				Value:  BoolString(*ipv6.Forwarding),
			},
		)
	}

	if ipv6.AcceptRA != nil && *ipv6.AcceptRA {
		settings = append(
			settings,
			Setting{
				Family: FamilyIPv6,
				Leaf:   SysctlLeafAcceptRA,
				Value:  "2",
			},
		)
	}

	return settings
}

// BoolString encodes a boolean sysctl flag as "1"
// or "0".
//
// Callstack: netpolicy > [BoolString]
//
// Called by:
//
//	SettingsForConnection in this package.
//
// What it does:
//  1. Returns "1" when enabled is true and "0"
//     otherwise.
//
// Example:
//
//	Forwarding enabled=true formats as "1".
func BoolString(enabled bool) string {
	if enabled {
		return "1"
	}

	return "0"
}

// RestoreOrder ranks a journaled field for safe
// restoration order.
//
// Callstack: restore > [RestoreOrder]
//
// Called by:
//
//	SortForRestore in this package.
//
// What it does:
//  1. Restores accept_ra=0 first to stop new RAs
//     before reverting dependent flags.
//  2. Restores non-zero accept_ra last so flags
//     are in place before RAs resume.
//
// Example:
//
//	accept_ra original="0" sorts before autoconf,
//	which sorts before accept_ra original="2".
func RestoreOrder(field Field) int {
	if field.Family == FamilyIPv6 &&
		field.Leaf == SysctlLeafAcceptRA {
		if field.Original == "0" {
			return RestoreOrderEarly
		}

		return RestoreOrderLate
	}

	return RestoreOrderMiddle
}

// SortForRestore orders fields in place by
// RestoreOrder while preserving relative order.
//
// Callstack: restore > [SortForRestore]
//
// Called by:
//
//	OwnedKernelPolicyReconciler restore paths.
//
// Calls:
//
//	RestoreOrder in this package.
//
// What it does:
//  1. Runs a stable sort using RestoreOrder.
//
// Example:
//
//	Before pruning removed fields, sort guarantees
//	accept_ra disables run before autoconf reverts.
func SortForRestore(fields []Field) {
	sort.SliceStable(
		fields,
		func(i, j int) bool {
			return RestoreOrder(fields[i]) < RestoreOrder(fields[j])
		},
	)
}

// IsOwnedValue reports whether value matches the
// field's verified or pending journaled value.
//
// Callstack: restore > [IsOwnedValue]
//
// Called by:
//
//	OwnedKernelPolicyReconciler in the netlink backend.
//
// What it does:
//  1. Returns true when value equals Verified or
//     Pending on the journal record.
//
// Example:
//
//	If an operator changed accept_ra outside MWAN,
//	IsOwnedValue returns false and skips overwrite.
func IsOwnedValue(field Field, value string) bool {
	return field.Verified != nil && value == *field.Verified ||
		field.Pending != nil && value == *field.Pending
}
