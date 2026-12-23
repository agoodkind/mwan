package networkjson

// Frame-size resolution replaces ${link-mtu:<interface>} placeholders inside
// typed check-pkt-larger actions with the interface link MTU plus the 14-byte
// Ethernet header length required by Open vSwitch.
//
// Example:
//
//	Input:  check-pkt-larger bytes "${link-mtu:ptb0}" on an interface with MTU 1450
//	Output: check-pkt-larger bytes 1464

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const ethernetHeaderBytes = 14

var (
	errMTUOperand     = errors.New("use ${link-mtu:<interface>} with check-pkt-larger")
	errMissingLinkMTU = errors.New("set link/mtu for check-pkt-larger")
	errFrameSize      = errors.New("frame size exceeds the check-pkt-larger limit")
	errMTUInterface   = errors.New("check-pkt-larger references unknown interface")
)

// Linux uses the egress link MTU for ICMP errors. OVS check_pkt_larger
// counts the Ethernet header as well, excluding VLAN tags.
func (loaded *Config) resolveFrameSizes(actions []ovsconfig.Action) error {
	for index := range actions {
		action := &actions[index]
		if action.Clone != nil {
			if err := loaded.resolveFrameSizes(action.Clone.Actions); err != nil {
				return err
			}
		}

		if action.CheckPktLarger == nil || action.CheckPktLarger.Bytes.LinkMTU == "" {
			continue
		}

		raw := action.CheckPktLarger.Bytes.LinkMTU
		name, hasPrefix := strings.CutPrefix(raw, "${link-mtu:")
		name, hasSuffix := strings.CutSuffix(name, "}")
		if !hasPrefix || !hasSuffix || name == "" || strings.ContainsAny(name, "{}(),: \t\r\n/") {
			slog.Error("Invalid OpenFlow MTU reference", "action", action.ID, "err", errMTUOperand)

			return fmt.Errorf("action %d: %w", action.ID, errMTUOperand)
		}

		length, err := loaded.frameLength(name)
		if err != nil {
			return err
		}

		action.CheckPktLarger.Bytes = ovsconfig.FrameSize{
			Bytes:   length,
			LinkMTU: "",
		}
	}

	return nil
}

func (loaded *Config) frameLength(name string) (uint16, error) {
	for _, connection := range loaded.Connections {
		if connection.Name != name {
			continue
		}

		if connection.Link == nil || connection.Link.MTU == nil {
			slog.Error("Missing link MTU", "interface", name, "err", errMissingLinkMTU)

			return 0, fmt.Errorf("interface %q: %w", name, errMissingLinkMTU)
		}

		mtu := *connection.Link.MTU
		if mtu > math.MaxUint16-ethernetHeaderBytes {
			return 0, fmt.Errorf("interface %q MTU %d: %w", name, mtu, errFrameSize)
		}

		total := mtu + ethernetHeaderBytes
		if total > math.MaxUint16 {
			return 0, fmt.Errorf("interface %q MTU %d: %w", name, mtu, errFrameSize)
		}

		return uint16(total), nil
	}

	return 0, fmt.Errorf("%w %q", errMTUInterface, name)
}
