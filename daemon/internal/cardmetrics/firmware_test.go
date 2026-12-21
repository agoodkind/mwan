package cardmetrics_test

// Unit tests for Linux devlink DEVLINK_CMD_INFO_GET attribute decoding verify
// that running and stored firmware versions are preserved separately and that
// truncated netlink payloads return errors.
//
// Example:
//
//	Input:  binary netlink attributes for running fw 24.50.1002 and stored fw 24.51.1002
//	Output: DevlinkFirmwareInfo keeping RunningFirmware and StoredFirmware distinct

import (
	"encoding/binary"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func encodeNetlinkAttr(attrType uint16, payload []byte) []byte {
	attrLen := 4 + len(payload)
	aligned := (attrLen + 3) &^ 3
	buf := make([]byte, aligned)
	binary.NativeEndian.PutUint16(buf[0:2], uint16(attrLen))
	binary.NativeEndian.PutUint16(buf[2:4], attrType)
	copy(buf[4:], payload)

	return buf
}

func encodeVersionNested(containerType uint16, name, value string) []byte {
	var nested []byte
	nested = append(nested, encodeNetlinkAttr(103, append([]byte(name), 0))...)
	nested = append(nested, encodeNetlinkAttr(104, append([]byte(value), 0))...)

	return encodeNetlinkAttr(containerType|0x8000, nested)
}

func TestParseDevlinkInfoAttrsSeparatesRunningAndStoredFirmware(t *testing.T) {
	t.Parallel()

	var payload []byte
	payload = append(payload, encodeNetlinkAttr(98, append([]byte("mlx5_core"), 0))...)
	payload = append(payload, encodeVersionNested(101, "fw", "24.50.1002")...)
	payload = append(payload, encodeVersionNested(102, "fw", "24.51.1002")...)
	payload = append(payload, encodeVersionNested(101, "fw.psid", "MT_0000000704")...)

	info, err := cardmetrics.ParseDevlinkInfoAttrs(payload)
	if err != nil {
		t.Fatalf("ParseDevlinkInfoAttrs failed: %v", err)
	}

	if info.DriverName != "mlx5_core" {
		t.Fatalf("expected driver mlx5_core, got %q", info.DriverName)
	}

	if info.RunningFirmware != "24.50.1002" || info.StoredFirmware != "24.51.1002" {
		t.Fatalf(
			"unexpected firmware versions: running=%q stored=%q",
			info.RunningFirmware,
			info.StoredFirmware,
		)
	}
}

func TestParseDevlinkInfoAttrsRejectsTruncatedHeader(t *testing.T) {
	t.Parallel()

	info, err := cardmetrics.ParseDevlinkInfoAttrs([]byte{1, 2})
	if err == nil {
		t.Fatal("expected error for truncated netlink attribute header")
	}

	if !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated error detail, got %v", err)
	}

	if info.RunningFirmware != "" || info.StoredFirmware != "" {
		t.Fatalf("expected empty firmware info on error, got %+v", info)
	}
}
