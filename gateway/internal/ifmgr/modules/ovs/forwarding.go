package ovs

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os/exec"
	"path/filepath"
	"slices"

	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"
)

const blockedDirections = openflow15.PC_NO_RECV | openflow15.PC_NO_FWD

type portBlock struct {
	Socket   string
	BridgeID string
	Ports    map[string]blockedPort
}

type blockedPort struct {
	Number   uint32                    `json:"number"`
	Config   uint32                    `json:"config"`
	Hardware [openflow15.ETH_ALEN]byte `json:"hardware"`
}

func preparePortBlock(
	ctx context.Context,
	socket string,
	bridgeID string,
	ports map[string]uint32,
) (*portBlock, error) {
	saved := make(map[string]blockedPort, len(ports))
	err := withSwitch(
		ctx,
		socket,
		bridgeID,
		func(conn net.Conn, _ *installedEntries) error {
			for _, name := range slices.Sorted(maps.Keys(ports)) {
				port, err := readPortConfig(ctx, conn, name, ports[name])
				if err != nil {
					return err
				}

				saved[name] = port
			}

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return &portBlock{Socket: socket, BridgeID: bridgeID, Ports: saved}, nil
}

func (ports *portBlock) block(ctx context.Context) error {
	if err := ports.setDirections(ctx, true); err != nil {
		return err
	}

	return ports.waitForRevalidation(ctx)
}

func (ports *portBlock) restore(ctx context.Context) error {
	if err := ports.waitForRevalidation(ctx); err != nil {
		return err
	}

	return ports.cancel(ctx)
}

func (ports *portBlock) cancel(ctx context.Context) error {
	return ports.setDirections(ctx, false)
}

// A barrier confirms OpenFlow changes while the datapath can still use cached
// actions. The first wait can finish a sweep that began before the update.
// The second waits for a full sweep after the update.
func (ports *portBlock) waitForRevalidation(ctx context.Context) error {
	for range 2 {
		command := exec.CommandContext(ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")
		command.Env = append(command.Environ(), "OVS_RUNDIR="+filepath.Dir(ports.Socket))
		if output, err := command.CombinedOutput(); err != nil {
			slog.ErrorContext(
				ctx,
				"OVS datapath revalidation failed",
				"bridge",
				ports.BridgeID,
				"err",
				err,
			)

			return fmt.Errorf(
				"wait for OVS datapath revalidation with ovs-appctl: %w: %s",
				err,
				bytes.TrimSpace(output),
			)
		}
	}

	return nil
}

func (ports *portBlock) setDirections(ctx context.Context, block bool) error {
	return withSwitch(
		ctx,
		ports.Socket,
		ports.BridgeID,
		func(conn net.Conn, _ *installedEntries) error {
			names := slices.Sorted(maps.Keys(ports.Ports))
			for _, name := range names {
				stored := ports.Ports[name]
				current, err := readPortConfig(ctx, conn, name, stored.Number)
				if err != nil {
					return err
				}

				if current.Hardware != stored.Hardware {
					slog.ErrorContext(
						ctx,
						"OpenFlow port address changed",
						"port",
						name,
						"err",
						errInterfaceConfig,
					)

					return fmt.Errorf(
						"hardware address changed on port %q: %w",
						name,
						errInterfaceConfig,
					)
				}
			}

			expected := maps.Clone(ports.Ports)

			for _, name := range names {
				port := expected[name]
				if block {
					port.Config = blockedDirections
					expected[name] = port
				}

				mod := openflow15.NewPortMod(int(port.Number))
				mod.Mask = blockedDirections
				mod.Config = port.Config
				copy(mod.HWAddr, port.Hardware[:])
				if err := sendOpenFlow(ctx, conn, mod); err != nil {
					slog.ErrorContext(ctx, "OpenFlow port update failed", "port", name, "err", err)

					return fmt.Errorf("change forwarding on port %q: %w", name, err)
				}
			}

			barrier := openflow15.NewBarrierRequest()
			if err := sendOpenFlow(ctx, conn, barrier); err != nil {
				return err
			}

			if _, err := receiveOpenFlow(
				ctx,
				conn,
				openflow15.Type_BarrierReply,
				barrier.Xid,
				nil,
			); err != nil {
				return err
			}

			for _, name := range names {
				port, err := readPortConfig(ctx, conn, name, expected[name].Number)
				if err != nil {
					return err
				}

				if port != expected[name] {
					slog.ErrorContext(
						ctx,
						"Unexpected OpenFlow forwarding flags",
						"port",
						name,
						"err",
						errInterfaceConfig,
					)

					return fmt.Errorf(
						"verify forwarding flags on port %q: %w",
						name,
						errInterfaceConfig,
					)
				}
			}

			return nil
		},
	)
}

func readPortConfig(
	ctx context.Context,
	conn net.Conn,
	name string,
	number uint32,
) (blockedPort, error) {
	var port blockedPort
	request := new(openflow15.MultipartRequest)
	request.Header = openflow15.NewOfp15Header()
	request.Header.Type = openflow15.Type_MultiPartRequest
	request.Type = openflow15.MultipartType_PortDesc
	request.Body = []util.Message{openflow15.NewPortMultipartRequest(number)}
	if err := sendOpenFlow(ctx, conn, request); err != nil {
		return port, err
	}

	reply, err := receiveOpenFlow(ctx, conn, openflow15.Type_MultiPartReply, request.Xid, nil)
	if err != nil {
		return port, err
	}

	// OpenFlow 1.5 stores the record length after the port number. Only
	// the fixed header identifies the port and its forwarding settings.
	const portHeaderLength = 40
	if len(reply) < multipartHeaderLength+portHeaderLength ||
		binary.BigEndian.Uint16(reply[8:]) != request.Type ||
		binary.BigEndian.Uint16(reply[10:]) != 0 {
		slog.ErrorContext(
			ctx,
			"Invalid OpenFlow port reply",
			"port",
			name,
			"err",
			errOpenFlowHeader,
		)

		return port, fmt.Errorf("read OpenFlow port %q: %w", name, errOpenFlowHeader)
	}

	record := reply[multipartHeaderLength:]
	if binary.BigEndian.Uint32(record) != number ||
		int(binary.BigEndian.Uint16(record[4:])) != len(record) ||
		string(bytes.TrimRight(record[16:32], "\x00")) != name {
		slog.ErrorContext(
			ctx,
			"OpenFlow port identity mismatch",
			"port",
			name,
			"number",
			number,
			"err",
			errInterfaceConfig,
		)

		return port, fmt.Errorf(
			"verify OpenFlow port %q (%d): %w",
			name,
			number,
			errInterfaceConfig,
		)
	}

	port.Number = number
	port.Config = binary.BigEndian.Uint32(record[32:]) & blockedDirections
	copy(port.Hardware[:], record[8:14])

	return port, nil
}
