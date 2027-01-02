package cardmetrics

// Pure parser for Linux devlink DEVLINK_CMD_INFO_GET generic netlink
// attributes extracts driver name and separate running against stored firmware
// versions without invoking external tools.
//
// Example:
//
//	Input:  netlink attributes carrying running fw 24.50.1002 and stored fw 24.51.1002
//	Output: DevlinkFirmwareInfo with both version strings preserved separately

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

const (
	devlinkAttrInfoDriverName     = 98
	devlinkAttrInfoVersionRunning = 101
	devlinkAttrInfoVersionStored  = 102
	devlinkAttrInfoVersionName    = 103
	devlinkAttrInfoVersionValue   = 104
	netlinkAttrHeaderSize         = 4
	netlinkAlignMask              = 3
	netlinkTypeMask               = 0x3fff
)

var errInvalidDevlinkMsg = errors.New("invalid devlink netlink attribute payload")

// DevlinkFirmwareInfo holds driver name and running against stored firmware
// versions decoded from DEVLINK_CMD_INFO_GET.
type DevlinkFirmwareInfo struct {
	DriverName      string
	RunningFirmware string
	StoredFirmware  string
}

// ParseDevlinkInfoAttrs decodes generic netlink attributes returned by
// DEVLINK_CMD_INFO_GET into separate running and stored firmware strings.
//
// Example:
//
//	Input:  netlink attributes with running fw 24.50.1002 and stored fw 24.51.1002
//	Output: DevlinkFirmwareInfo with RunningFirmware 24.50.1002 and StoredFirmware 24.51.1002
func ParseDevlinkInfoAttrs(payload []byte) (DevlinkFirmwareInfo, error) {
	var info DevlinkFirmwareInfo

	visit := func(attrType uint16, value []byte) error {
		switch attrType {
		case devlinkAttrInfoDriverName:
			info.DriverName = decodeCString(value)
		case devlinkAttrInfoVersionRunning:
			key, ver, nestedErr := parseVersionPair(value)
			if nestedErr != nil {
				return nestedErr
			}

			if key == "fw" {
				info.RunningFirmware = ver
			}
		case devlinkAttrInfoVersionStored:
			key, ver, nestedErr := parseVersionPair(value)
			if nestedErr != nil {
				return nestedErr
			}

			if key == "fw" {
				info.StoredFirmware = ver
			}
		}

		return nil
	}

	if err := UnmarshalNetlinkAttrs(payload, visit); err != nil {
		var empty DevlinkFirmwareInfo

		return empty, err
	}

	return info, nil
}

func parseVersionPair(payload []byte) (string, string, error) {
	var key, value string

	visit := func(attrType uint16, raw []byte) error {
		switch attrType {
		case devlinkAttrInfoVersionName:
			key = decodeCString(raw)
		case devlinkAttrInfoVersionValue:
			value = decodeCString(raw)
		}

		return nil
	}

	if err := UnmarshalNetlinkAttrs(payload, visit); err != nil {
		return "", "", err
	}

	return key, value, nil
}

// UnmarshalNetlinkAttrs walks 4-byte-aligned netlink TLV attributes in data
// and invokes visit with each attribute type and payload slice.
//
// Callstack: cardmetrics > devlink > [parse netlink attrs]
//
// What it does:
//  1. Reads the native-endian length and type header for each attribute.
//  2. Validates bounds and 4-byte alignment before calling visit.
//
// Example:
//
//	A 12-byte TLV payload containing devlink attribute type 1 and value
//	"pci" invokes visit once with type 1 and the 4-byte slice "pci\x00".
func UnmarshalNetlinkAttrs(data []byte, visit func(uint16, []byte) error) error {
	offset := 0
	for offset < len(data) {
		if len(data)-offset < netlinkAttrHeaderSize {
			slog.Warn("cardmetrics: truncated netlink attribute", "err", errInvalidDevlinkMsg)

			return fmt.Errorf("%w: truncated attribute header", errInvalidDevlinkMsg)
		}

		attrLen := int(binary.NativeEndian.Uint16(data[offset : offset+2]))
		attrType := binary.NativeEndian.Uint16(data[offset+2:offset+4]) & netlinkTypeMask
		if attrLen < netlinkAttrHeaderSize || offset+attrLen > len(data) {
			slog.Warn(
				"cardmetrics: netlink attribute out of bounds",
				"length",
				attrLen,
				"err",
				errInvalidDevlinkMsg,
			)

			return fmt.Errorf(
				"%w: attribute length %d out of bounds",
				errInvalidDevlinkMsg,
				attrLen,
			)
		}

		value := data[offset+netlinkAttrHeaderSize : offset+attrLen]
		if err := visit(attrType, value); err != nil {
			return err
		}

		aligned := (attrLen + netlinkAlignMask) &^ netlinkAlignMask
		if aligned == 0 {
			slog.Warn("cardmetrics: zero aligned attribute length", "err", errInvalidDevlinkMsg)

			return fmt.Errorf("%w: zero aligned attribute length", errInvalidDevlinkMsg)
		}

		offset += aligned
	}

	return nil
}

func decodeCString(raw []byte) string {
	return strings.TrimRight(string(raw), "\x00")
}
