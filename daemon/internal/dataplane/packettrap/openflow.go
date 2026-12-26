package packettrap

// OpenFlow derivation turns a declarative Trap into OpenFlow 1.5 meter
// definitions, ICMPv6 error intercept rules for the NPT entry table, and
// table-0 return rules that strip the internal trap VLAN tag and resume the
// original flow's egress actions.
//
// Example:
//
//	Trap for wan-48 (MeterID 1000, rate 1000 pps, ports pc-trap48-e/i) emits:
//	  - OFPT_METER_MOD id=1000 flags=PKTPS|STATS band=DROP rate=1000
//	  - 4 outbound intercept rules (icmp6,icmp_type=1..4,ipv6_src=fd01:203:405::/48)
//	  - 4 inbound intercept rules (icmp6,icmp_type=1..4,ipv6_dst=2001:db8:1::/48)
//	  - 2 return rules in table 0 matching in_port=<trap_peer>,dl_vlan=<tag>

import (
	"errors"
	"fmt"
	"log/slog"

	"antrea.io/libOpenflow/openflow15"
)

const trapDirectionsCount = 2

var (
	errUnknownTrapPort = errors.New("packet trap port does not have an OpenFlow port number")
	errInvalidMeterCmd = errors.New("unsupported OpenFlow meter command")
)

// InterceptRule describes one OpenFlow flow placed inside a connection's NPT
// entry table to divert ICMPv6 error packets to the Linux eBPF trap port.
type InterceptRule struct {
	Direction string
	ICMPType  uint8
	Priority  uint16
	Match     string
	Actions   string
}

// ReturnRule describes one OpenFlow table-0 match that receives a translated
// packet back from the Linux trap port pair and strips its internal VLAN tag
// before running the original flow's egress actions.
type ReturnRule struct {
	Direction   string
	Table       uint8
	Priority    uint16
	Match       string
	StripAction string
}

// MeterMod builds an OpenFlow 1.5 MeterMod message for trap with the given
// command (MC_ADD, MC_MODIFY, or MC_DELETE).
//
// Example:
//
//	Input:  trap wan-48 (MeterID 1000, RateLimitPPS 1000) and openflow15.MC_ADD
//	Output: MeterMod with PKTPS|STATS flags and one drop band at 1000 pps
func MeterMod(trap Trap, command uint16) (*openflow15.MeterMod, error) {
	switch command {
	case openflow15.MC_ADD, openflow15.MC_MODIFY, openflow15.MC_DELETE:
	default:
		slog.Error(
			"Unsupported OpenFlow meter command",
			"command",
			command,
			"err",
			errInvalidMeterCmd,
		)

		return nil, fmt.Errorf("%w: %d", errInvalidMeterCmd, command)
	}

	mod := openflow15.NewMeterMod()
	mod.Command = command
	mod.Flags = openflow15.MF_PKTPS | openflow15.MF_STATS
	mod.MeterId = trap.MeterID

	if command != openflow15.MC_DELETE {
		band := openflow15.NewMeterBandDrop()
		band.Rate = trap.RateLimitPPS
		mod.AddMeterBand(band)
	}

	return mod, nil
}

// MeterDeleteMod builds an OpenFlow 1.5 MC_DELETE message for a stale trap
// meter ID.
//
// Example:
//
//	Input:  meterID 1002
//	Output: MeterMod with Command openflow15.MC_DELETE and MeterId 1002
func MeterDeleteMod(meterID uint32) *openflow15.MeterMod {
	mod := openflow15.NewMeterMod()
	mod.Command = openflow15.MC_DELETE
	mod.MeterId = meterID

	return mod
}

// InterceptRules derives the OpenFlow intercept rules for trap in both
// outbound (LAN->WAN) and inbound (WAN->LAN) directions.
//
// Each rule applies the trap's rate-limiting OpenFlow meter, pushes an 802.1Q
// VLAN header carrying the caller's return tag from NXM_NX_REG4[0..11],
// outputs to the direction's trap port, clears deferred actions via
// clearTable, and exits the pipeline so the untranslated packet is not also
// forwarded by the caller flow.
//
// Example:
//
//	Outbound ICMPv6 type 2 on wan-48 matches:
//	  icmp6,icmp_type=2,ipv6_src=fd01:203:405::/48
//	and executes:
//	  meter:1000,push_vlan:0x8100,move:NXM_NX_REG4[0..11]->NXM_OF_VLAN_TCI[0..11],output:4,resubmit(,252),exit
func InterceptRules(
	trap Trap,
	portNumbers map[string]uint32,
	clearTable uint8,
) ([]InterceptRule, error) {
	egressPort, found := portNumbers[trap.Handler.EgressPort]
	if !found {
		slog.Error(
			"Packet trap egress port missing OpenFlow number",
			"trap",
			trap.Name,
			"port",
			trap.Handler.EgressPort,
			"err",
			errUnknownTrapPort,
		)

		return nil, fmt.Errorf(
			"packet trap %q egress-port %q: %w",
			trap.Name,
			trap.Handler.EgressPort,
			errUnknownTrapPort,
		)
	}

	ingressPort, found := portNumbers[trap.Handler.IngressPort]
	if !found {
		slog.Error(
			"Packet trap ingress port missing OpenFlow number",
			"trap",
			trap.Name,
			"port",
			trap.Handler.IngressPort,
			"err",
			errUnknownTrapPort,
		)

		return nil, fmt.Errorf(
			"packet trap %q ingress-port %q: %w",
			trap.Name,
			trap.Handler.IngressPort,
			errUnknownTrapPort,
		)
	}

	rules := make([]InterceptRule, 0, len(trap.Match.ICMPv6Types)*trapDirectionsCount)

	for _, icmpType := range trap.Match.ICMPv6Types {
		rules = append(
			rules,
			InterceptRule{
				Direction: DirectionOutbound,
				ICMPType:  icmpType,
				Priority:  InterceptPriority,
				Match: fmt.Sprintf(
					"icmp6,icmpv6_type=%d,ipv6_src=%s",
					icmpType,
					trap.Match.InternalPrefix.String(),
				),
				Actions: fmt.Sprintf(
					"meter:%d,push_vlan:0x8100,"+
						"move:NXM_NX_REG4[0..11]->NXM_OF_VLAN_TCI[0..11],"+
						"output:%d,resubmit(,%d),exit",
					trap.MeterID,
					egressPort,
					clearTable,
				),
			},
		)
	}

	for _, icmpType := range trap.Match.ICMPv6Types {
		rules = append(
			rules,
			InterceptRule{
				Direction: DirectionInbound,
				ICMPType:  icmpType,
				Priority:  InterceptPriority,
				Match: fmt.Sprintf(
					"icmp6,icmpv6_type=%d,ipv6_dst=%s",
					icmpType,
					trap.Match.ExternalPrefix.String(),
				),
				Actions: fmt.Sprintf(
					"meter:%d,push_vlan:0x8100,"+
						"move:NXM_NX_REG4[0..11]->NXM_OF_VLAN_TCI[0..11],"+
						"output:%d,resubmit(,%d),exit",
					trap.MeterID,
					ingressPort,
					clearTable,
				),
			},
		)
	}

	return rules, nil
}

// ReturnRules derives the table-0 OpenFlow rules that match packets returning
// from trap's Linux veth pair with internal tag vlanID.
//
// Outbound packets leave OVS via EgressPort (where tc/egress translates them)
// and return to OVS via IngressPort. Inbound packets leave OVS via IngressPort
// and return to OVS via EgressPort (where tc/ingress translates them).
//
// Example:
//
//	Input:  trap wan-48 (egress port 4, ingress port 5) and vlanID 4094
//	Output: two ReturnRules matching ipv6,in_port=5,dl_vlan=4094 and
//	        ipv6,in_port=4,dl_vlan=4094
func ReturnRules(
	trap Trap,
	portNumbers map[string]uint32,
	vlanID uint16,
) ([]ReturnRule, error) {
	egressPort, found := portNumbers[trap.Handler.EgressPort]
	if !found {
		slog.Error(
			"Packet trap egress port missing OpenFlow number",
			"trap",
			trap.Name,
			"port",
			trap.Handler.EgressPort,
			"err",
			errUnknownTrapPort,
		)

		return nil, fmt.Errorf(
			"packet trap %q egress-port %q: %w",
			trap.Name,
			trap.Handler.EgressPort,
			errUnknownTrapPort,
		)
	}

	ingressPort, found := portNumbers[trap.Handler.IngressPort]
	if !found {
		slog.Error(
			"Packet trap ingress port missing OpenFlow number",
			"trap",
			trap.Name,
			"port",
			trap.Handler.IngressPort,
			"err",
			errUnknownTrapPort,
		)

		return nil, fmt.Errorf(
			"packet trap %q ingress-port %q: %w",
			trap.Name,
			trap.Handler.IngressPort,
			errUnknownTrapPort,
		)
	}

	return []ReturnRule{
		{
			Direction:   DirectionOutbound,
			Table:       0,
			Priority:    ReturnPriority,
			Match:       fmt.Sprintf("ipv6,in_port=%d,dl_vlan=%d", ingressPort, vlanID),
			StripAction: "strip_vlan",
		},
		{
			Direction:   DirectionInbound,
			Table:       0,
			Priority:    ReturnPriority,
			Match:       fmt.Sprintf("ipv6,in_port=%d,dl_vlan=%d", egressPort, vlanID),
			StripAction: "strip_vlan",
		},
	}, nil
}
