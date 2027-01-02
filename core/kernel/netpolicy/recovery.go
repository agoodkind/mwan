package netpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"time"
)

// ClockSnapshot records wall time, kernel boot ID,
// and monotonic uptime when a lease is persisted.
type ClockSnapshot struct {
	WallTime time.Time     `json:"wall_time"`
	BootID   string        `json:"boot_id"`
	Uptime   time.Duration `json:"uptime"`
}

var (
	// ErrRecoveryDirRequired reports an invalid
	// lease recovery directory path.
	ErrRecoveryDirRequired = errors.New("absolute clean lease recovery directory is required")
	// ErrInvalidLeaseClockSnapshot reports missing
	// or negative clock fields on a lease record.
	ErrInvalidLeaseClockSnapshot = errors.New("invalid lease clock snapshot")
	// ErrLeaseUptimeBackward reports monotonic
	// uptime moving backward on the same boot.
	ErrLeaseUptimeBackward = errors.New("lease uptime moved backward")
	// ErrLeaseWallClockBackward reports wall time
	// moving backward across a reboot.
	ErrLeaseWallClockBackward = errors.New("lease wall clock moved backward")
	// ErrUnknownRecoveryFilename reports a filename
	// that does not match the hashed JSON layout.
	ErrUnknownRecoveryFilename = errors.New("unknown lease recovery filename")
	// ErrInvalidRecoveryFilename reports a non-hex
	// or non-canonical hashed filename.
	ErrInvalidRecoveryFilename = errors.New("invalid lease recovery filename")
	// ErrTrailingJSONValue reports extra JSON data
	// after the expected single object.
	ErrTrailingJSONValue = errors.New("trailing JSON value")
)

// ValidateRecoveryDir checks that directory is an
// absolute, clean, non-root path.
//
// Callstack: startup > recovery > [ValidateRecoveryDir]
//
// Called by:
//
//	NewLeaseRecoveryStore in the fs backend.
//
// What it does:
//  1. Rejects empty, relative, uncleaned, or root
//     directory paths before any disk access.
//
// Example:
//
//	"/var/lib/mwan/leases" passes validation;
//	"leases/" returns ErrRecoveryDirRequired.
func ValidateRecoveryDir(directory string) error {
	if directory == "" ||
		!filepath.IsAbs(directory) ||
		directory != filepath.Clean(directory) ||
		directory == string(filepath.Separator) {
		return ErrRecoveryDirRequired
	}

	return nil
}

// LeaseElapsed computes elapsed time between saved
// and current clock snapshots.
//
// Callstack: recovery > [LeaseElapsed]
//
// Called by:
//
//	DHCPv4 and DHCPv6 lease recovery loaders.
//
// What it does:
//  1. Uses monotonic uptime difference when boot
//     IDs match.
//  2. Falls back to wall clock difference across
//     reboots.
//  3. Rejects backward clocks or invalid snapshots.
//
// Example:
//
//	A 20s daemon restart on the same boot returns
//	20s from uptime difference even if NTP jumped.
func LeaseElapsed(
	saved ClockSnapshot,
	current ClockSnapshot,
) (time.Duration, error) {
	if saved.WallTime.IsZero() ||
		saved.BootID == "" ||
		saved.Uptime < 0 ||
		current.Uptime < 0 {
		return 0, ErrInvalidLeaseClockSnapshot
	}

	if saved.BootID == current.BootID {
		if current.Uptime < saved.Uptime {
			return 0, ErrLeaseUptimeBackward
		}

		return current.Uptime - saved.Uptime, nil
	}

	if current.WallTime.Before(saved.WallTime) {
		return 0, ErrLeaseWallClockBackward
	}

	return current.WallTime.Sub(saved.WallTime), nil
}

// RebaseDeadline shifts a saved lease deadline into
// the current wall clock frame using elapsed time.
//
// Callstack: recovery > [RebaseDeadline]
//
// Called by:
//
//	DHCPv4 and DHCPv6 recovery loaders on startup.
//
// What it does:
//  1. Preserves zero deadlines unchanged.
//  2. Computes remaining duration relative to the
//     saved snapshot and adds it to current time.
//
// Example:
//
//	A lease saved with 1h left and loaded 20s
//	later rebases to 59m40s from current wall time.
func RebaseDeadline(
	deadline time.Time,
	saved ClockSnapshot,
	current ClockSnapshot,
	elapsed time.Duration,
) time.Time {
	if deadline.IsZero() {
		return time.Time{}
	}

	remaining := deadline.Sub(saved.WallTime) - elapsed

	return current.WallTime.Add(remaining)
}

// DHCPv4Identity encodes the DHCPv4 client identity
// token for recovery record matching.
//
// Callstack: recovery > [DHCPv4Identity]
//
// Called by:
//
//	DHCPv4 lease recovery save and load paths.
//
// What it does:
//  1. Prefixes explicit clientID with byte 1.
//  2. Otherwise prefixes hardware address with
//     byte 2. Distinct prefix bytes prevent
//     namespace collisions.
//
// Example:
//
//	Empty clientID falls back to hardware bytes
//	prefixed with 0x02.
func DHCPv4Identity(
	clientID []byte,
	hardware net.HardwareAddr,
) []byte {
	if len(clientID) != 0 {
		return append([]byte{1}, clientID...)
	}

	return append([]byte{2}, hardware...)
}

// RecoveryFilename returns the SHA-256 JSON filename
// for a connection ID and protocol pair.
//
// Callstack: recovery > [RecoveryFilename]
//
// Called by:
//
//	LeaseRecoveryStore path resolution helpers.
//
// What it does:
//  1. Hashes connectionID, NUL byte, and protocol
//     with SHA-256 and appends ".json".
//
// Example:
//
//	("wan-isp1", "dhcpv4") returns a 64-hex-char
//	filename ending in ".json".
func RecoveryFilename(
	connectionID string,
	protocol string,
) string {
	input := []byte(connectionID + "\x00" + protocol)
	sum := sha256.Sum256(input)

	return hex.EncodeToString(sum[:]) + ".json"
}

// ParseRecoveryFilename validates that name is a
// lowercase 64-character SHA-256 hex JSON filename.
//
// Callstack: recovery > [ParseRecoveryFilename]
//
// Called by:
//
//	LeaseRecoveryStore pruning helpers.
//
// What it does:
//  1. Verifies the ".json" suffix and exact hex
//     digest length.
//  2. Rejects uppercase or non-hex names.
//
// Example:
//
//	"notes.txt" returns ErrUnknownRecoveryFilename.
func ParseRecoveryFilename(name string) (string, error) {
	base := strings.TrimSuffix(name, ".json")
	if !strings.HasSuffix(name, ".json") ||
		len(base) != sha256.Size*2 {
		return "", ErrUnknownRecoveryFilename
	}

	encodedHash, err := hex.DecodeString(base)
	if err != nil || hex.EncodeToString(encodedHash) != base {
		return "", ErrInvalidRecoveryFilename
	}

	return base, nil
}

// DecodeStrictJSON decodes a single JSON value with
// unknown fields and trailing data rejected.
//
// Callstack: recovery > [DecodeStrictJSON]
//
// Called by:
//
//	LeaseStore and LeaseRecoveryStore in the fs backend.
//
// What it does:
//  1. Enables DisallowUnknownFields on decoder.
//  2. Invokes decode and checks that only EOF
//     remains in the input buffer.
//
// Example:
//
//	A recovery file with an extra trailing object
//	returns ErrTrailingJSONValue.
func DecodeStrictJSON(
	data []byte,
	decode func(*json.Decoder) error,
) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decode(decoder); err != nil {
		return err
	}

	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return ErrTrailingJSONValue
		}

		slog.Warn("netpolicy: trailing JSON decode failed", "err", err)

		return fmt.Errorf("decode trailing data: %w", err)
	}

	return nil
}
