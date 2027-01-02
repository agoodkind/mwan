//go:build linux

package telemetry

// Linux devlink generic netlink queries read esw_multiport runtime state and
// running against stored NIC firmware versions per physical PCI chip without
// invoking external commands.
//
// Example:
//
//	Input:  ChipMetrics for PCI device 0000:03:00.0
//	Output: ChipMetrics populated with ESWMultiport, RunningFirmware, and StoredFirmware

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"

	mdnetlink "github.com/mdlayher/netlink"
	vishnetlink "github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/cardmetrics"
)

const (
	genlIDCtrl          = 0x10
	ctrlCmdGetFamily    = 3
	ctrlAttrFamilyID    = 1
	ctrlAttrFamilyName  = 2
	genlHeaderSize      = 4
	devlinkFamilyName   = "devlink"
	devlinkCmdInfoGet   = 51
	devlinkAttrBusName  = 1
	devlinkAttrDevName  = 2
	devlinkMultiportKey = "esw_multiport"
)

var errDevlinkFamilyNotFound = errors.New("devlink generic netlink family not found")

func enrichDevlinkChips(ctx context.Context, chips []cardmetrics.ChipMetrics) []string {
	if len(chips) == 0 {
		return nil
	}

	var warnings []string

	conn, familyID, err := openDevlinkGenl(ctx)
	if err != nil {
		warnings = append(warnings, "devlink info socket: "+err.Error())
	} else {
		defer func() { _ = conn.Close() }()
	}

	handle, handleErr := vishnetlink.NewHandle(unix.NETLINK_GENERIC)
	if handleErr != nil {
		warnings = append(warnings, "devlink param socket: "+handleErr.Error())
	} else {
		defer func() { _ = handle.Close() }()

		stopHandle := context.AfterFunc(ctx, func() { _ = handle.Close() })
		defer stopHandle()
	}

	for idx := range chips {
		if ctx.Err() != nil {
			break
		}

		device := chips[idx].PCIAddress
		if device == "" {
			continue
		}

		if conn != nil {
			info, infoErr := queryDevlinkInfo(ctx, conn, familyID, device)
			if infoErr != nil {
				warnings = append(warnings, fmt.Sprintf("devlink info %s: %v", device, infoErr))
			} else {
				chips[idx].DriverName = info.DriverName
				chips[idx].RunningFirmware = info.RunningFirmware
				chips[idx].StoredFirmware = info.StoredFirmware
				chips[idx].FirmwareMismatch = info.RunningFirmware != "" &&
					info.StoredFirmware != "" &&
					info.RunningFirmware != info.StoredFirmware
			}
		}

		if handle != nil {
			enabled, ok, paramErr := queryMultiportParam(ctx, handle, device)
			if paramErr != nil {
				msg := fmt.Sprintf("devlink %s %s: %v", devlinkMultiportKey, device, paramErr)
				warnings = append(warnings, msg)
			} else if ok {
				chips[idx].ESWMultiport = new(enabled)
			}
		}
	}

	return warnings
}

func openDevlinkGenl(ctx context.Context) (*mdnetlink.Conn, uint16, error) {
	conn, err := mdnetlink.Dial(unix.NETLINK_GENERIC, nil)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: open generic netlink failed", "err", err)

		return nil, 0, fmt.Errorf("open generic netlink: %w", err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			slog.WarnContext(ctx, "cardmetrics: set netlink deadline failed", "err", err)

			return nil, 0, fmt.Errorf("set netlink deadline: %w", err)
		}
	}

	familyID, err := resolveGenlFamilyID(ctx, conn, devlinkFamilyName)
	if err != nil {
		_ = conn.Close()

		return nil, 0, err
	}

	return conn, familyID, nil
}

func resolveGenlFamilyID(
	ctx context.Context,
	conn *mdnetlink.Conn,
	familyName string,
) (uint16, error) {
	ae := mdnetlink.NewAttributeEncoder()
	ae.String(ctrlAttrFamilyName, familyName)
	attrs, err := ae.Encode()
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: encode genl family lookup failed", "err", err)

		return 0, fmt.Errorf("encode genl family lookup: %w", err)
	}

	payload := make([]byte, genlHeaderSize+len(attrs))
	payload[0] = ctrlCmdGetFamily
	payload[1] = 1
	copy(payload[genlHeaderSize:], attrs)

	var req mdnetlink.Message
	req.Header.Type = genlIDCtrl
	req.Header.Flags = mdnetlink.Request
	req.Data = payload

	msgs, err := conn.Execute(req)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: resolve devlink family failed", "err", err)

		return 0, fmt.Errorf("resolve devlink family: %w", err)
	}

	for _, msg := range msgs {
		if len(msg.Data) < genlHeaderSize {
			continue
		}

		var familyID uint16
		var found bool

		visit := func(attrType uint16, raw []byte) error {
			if attrType == ctrlAttrFamilyID && len(raw) >= 2 {
				familyID = binary.NativeEndian.Uint16(raw[:2])
				found = true
			}

			return nil
		}

		if err := cardmetrics.UnmarshalNetlinkAttrs(msg.Data[genlHeaderSize:], visit); err == nil &&
			found {
			return familyID, nil
		}
	}

	return 0, errDevlinkFamilyNotFound
}

func queryDevlinkInfo(
	ctx context.Context,
	conn *mdnetlink.Conn,
	familyID uint16,
	device string,
) (cardmetrics.DevlinkFirmwareInfo, error) {
	var empty cardmetrics.DevlinkFirmwareInfo

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			slog.WarnContext(ctx, "cardmetrics: set devlink deadline failed", "err", err)

			return empty, fmt.Errorf("set devlink deadline: %w", err)
		}
	}

	ae := mdnetlink.NewAttributeEncoder()
	ae.String(devlinkAttrBusName, "pci")
	ae.String(devlinkAttrDevName, device)
	attrs, err := ae.Encode()
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: encode devlink info request failed", "err", err)

		return empty, fmt.Errorf("encode devlink info request: %w", err)
	}

	payload := make([]byte, genlHeaderSize+len(attrs))
	payload[0] = devlinkCmdInfoGet
	payload[1] = 1
	copy(payload[genlHeaderSize:], attrs)

	var req mdnetlink.Message
	req.Header.Type = mdnetlink.HeaderType(familyID)
	req.Header.Flags = mdnetlink.Request
	req.Data = payload

	msgs, err := conn.Execute(req)
	if err != nil {
		slog.WarnContext(
			ctx,
			"cardmetrics: devlink info query failed",
			"device",
			device,
			"err",
			err,
		)

		return empty, fmt.Errorf("devlink info %s: %w", device, err)
	}

	for _, msg := range msgs {
		if len(msg.Data) <= genlHeaderSize {
			continue
		}

		info, parseErr := cardmetrics.ParseDevlinkInfoAttrs(msg.Data[genlHeaderSize:])
		if parseErr != nil {
			slog.Warn("telemetry: parse devlink info attrs failed", "err", parseErr)

			return empty, fmt.Errorf("parse devlink info attrs: %w", parseErr)
		}

		return info, nil
	}

	return empty, nil
}

func queryMultiportParam(
	ctx context.Context,
	handle *vishnetlink.Handle,
	device string,
) (bool, bool, error) {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "cardmetrics: multiport check canceled", "device", device, "err", err)

		return false, false, fmt.Errorf("multiport check canceled: %w", err)
	}

	param, err := handle.DevlinkGetDeviceParamByName("pci", device, devlinkMultiportKey)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
			return false, false, nil
		}

		slog.WarnContext(
			ctx,
			"cardmetrics: read devlink param failed",
			"device",
			device,
			"err",
			err,
		)

		return false, false, fmt.Errorf(
			"read devlink %s on %s: %w",
			devlinkMultiportKey,
			device,
			err,
		)
	}

	if param == nil || param.Type != nl.DEVLINK_PARAM_TYPE_BOOL {
		return false, false, nil
	}

	for _, val := range param.Values {
		if val.CMODE == nl.DEVLINK_PARAM_CMODE_RUNTIME {
			return val.Data == true, true, nil
		}
	}

	return false, false, nil
}
