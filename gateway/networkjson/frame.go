package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

const ethernetHeaderBytes = 14

var (
	errMTUOperand     = errors.New("use ${link-mtu:interface}->field[bit] with check_pkt_larger")
	errMissingLinkMTU = errors.New("set link/mtu for check_pkt_larger")
	errFrameSize      = errors.New("frame size exceeds the check_pkt_larger limit")
	errMTUInterface   = errors.New("check_pkt_larger references unknown interface")
)

// Linux uses the egress link MTU for ICMP errors. OVS check_pkt_larger
// counts the Ethernet header as well, excluding VLAN tags.
func (loaded *Config) resolveFrameSizes(actions []ovsconfig.Action) error {
	for index, action := range actions {
		if !strings.Contains(action.Argument, "${link-mtu") {
			continue
		}

		value, ok := strings.CutPrefix(action.Argument, "${link-mtu:")
		name, field, complete := strings.Cut(value, "}->")
		if action.Name != "check_pkt_larger" || !ok || !complete || name == "" ||
			field == "" || strings.ContainsAny(field, "{},()") {
			slog.Error("Invalid OpenFlow MTU reference", "action", action.ID, "err", errMTUOperand)

			return fmt.Errorf("action %d: %w", action.ID, errMTUOperand)
		}

		length, err := loaded.frameLength(name)
		if err != nil {
			return err
		}

		actions[index].Argument = fmt.Sprintf("%d->%s", length, field)
	}

	return nil
}

func (loaded *Config) frameLength(name string) (uint32, error) {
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

		return mtu + ethernetHeaderBytes, nil
	}

	return 0, fmt.Errorf("%w %q", errMTUInterface, name)
}
