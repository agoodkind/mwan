package dhcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

const (
	// LeaseRecordVersion is the supported envelope
	// schema version for persisted lease records.
	LeaseRecordVersion = 1
	// MaxLeaseRecordSize caps encoded lease envelopes
	// at 1 MiB.
	MaxLeaseRecordSize = 1048576
)

var (
	// ErrLeaseRecordTooLarge reports an envelope that
	// exceeds MaxLeaseRecordSize.
	ErrLeaseRecordTooLarge = errors.New("lease record exceeds maximum size")
	// ErrUnsupportedLeaseVersion reports an unknown
	// envelope version number.
	ErrUnsupportedLeaseVersion = errors.New("unsupported lease record version")
	// ErrLeaseIdentityMismatch reports mismatched
	// connection ID or protocol in the envelope.
	ErrLeaseIdentityMismatch = errors.New("lease record identity mismatch")
	// ErrLeaseChecksumMismatch reports a SHA-256
	// verification failure on the record payload.
	ErrLeaseChecksumMismatch = errors.New("lease record checksum mismatch")
	// ErrLeaseEnvelopeMismatch reports record identity
	// differing from its outer envelope.
	ErrLeaseEnvelopeMismatch = errors.New("lease record envelope identity mismatch")
	// ErrLeaseIdentityIncomplete reports empty
	// required identity fields.
	ErrLeaseIdentityIncomplete = errors.New("lease record identity is incomplete")
	// ErrUnsupportedLeaseProtocol reports an unknown
	// lease protocol string.
	ErrUnsupportedLeaseProtocol = errors.New("unsupported lease protocol")
	// ErrLeaseClockPayload reports invalid clock
	// snapshot fields or malformed JSON payload.
	ErrLeaseClockPayload = errors.New("lease record clock or payload is invalid")
	// ErrTrailingJSONValue reports extra bytes after
	// the expected JSON object.
	ErrTrailingJSONValue = errors.New("trailing JSON value")
)

type leaseRecordEnvelope struct {
	Version      int             `json:"version"`
	ConnectionID string          `json:"connection_id"`
	Protocol     LeaseProtocol   `json:"protocol"`
	Checksum     string          `json:"checksum"`
	Record       json.RawMessage `json:"record"`
}

// EncodeLeaseRecord validates record and wraps it in
// a versioned SHA-256 JSON envelope.
//
// Callstack: lease > [dhcp] > json
//
// Called by:
//
//	LeaseStore implementations before disk writes.
//
// Calls:
//   - ValidateLeaseRecord (lease_record.go)
//
// What it does:
//  1. Validates required identity, clock, and JSON
//     payload fields on record.
//  2. Encodes record, computes its SHA-256 hex
//     digest, wraps it in a version 1 envelope, and
//     enforces MaxLeaseRecordSize.
//
// Example:
//
//	Encoding a DHCPv4 record for wan-isp1 yields a
//	JSON envelope ready for atomic persistence.
func EncodeLeaseRecord(record LeaseRecord) ([]byte, error) {
	if err := ValidateLeaseRecord(record); err != nil {
		return nil, err
	}

	encodedRecord, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("encode lease record: %w", err)
	}

	sum := sha256.Sum256(encodedRecord)
	envelope := leaseRecordEnvelope{
		Version:      LeaseRecordVersion,
		ConnectionID: record.ConnectionID,
		Protocol:     record.Protocol,
		Checksum:     hex.EncodeToString(sum[:]),
		Record:       encodedRecord,
	}
	encodedEnvelope, err := json.Marshal(envelope)
	if err != nil {
		slog.Warn("dhcp: encode lease envelope failed", "err", err)

		return nil, fmt.Errorf("encode lease envelope: %w", err)
	}

	if len(encodedEnvelope) > MaxLeaseRecordSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrLeaseRecordTooLarge, MaxLeaseRecordSize)
	}

	return encodedEnvelope, nil
}

// DecodeLeaseRecord strictly parses and verifies a
// persisted lease envelope against connectionID and
// protocol.
//
// Callstack: lease > [dhcp] > json
//
// Called by:
//
//	LeaseStore implementations during recovery.
//
// Calls:
//   - decodeStrictLeaseJSON (lease_record.go)
//   - ValidateLeaseRecord (lease_record.go)
//
// What it does:
//  1. Rejects payloads over MaxLeaseRecordSize and
//     decodes the envelope strictly.
//  2. Verifies version, expected identity, SHA-256
//     checksum, inner record schema, and envelope
//     consistency.
//
// Example:
//
//	A tampered checksum returns
//	ErrLeaseChecksumMismatch during startup recovery.
func DecodeLeaseRecord(
	data []byte,
	connectionID string,
	protocol LeaseProtocol,
) (LeaseRecord, error) {
	if len(data) > MaxLeaseRecordSize {
		return LeaseRecord{}, fmt.Errorf("%w: %d bytes", ErrLeaseRecordTooLarge, MaxLeaseRecordSize)
	}

	var envelope leaseRecordEnvelope
	if err := decodeStrictLeaseJSON(
		data,
		func(decoder *json.Decoder) error {
			if err := decoder.Decode(&envelope); err != nil {
				slog.Warn("dhcp: decode lease envelope JSON failed", "err", err)

				return fmt.Errorf("decode envelope: %w", err)
			}

			return nil
		},
	); err != nil {
		slog.Warn("dhcp: decode lease envelope failed", "connection_id", connectionID, "err", err)

		return LeaseRecord{}, fmt.Errorf("decode lease envelope: %w", err)
	}

	if envelope.Version != LeaseRecordVersion {
		return LeaseRecord{}, fmt.Errorf("%w: %d", ErrUnsupportedLeaseVersion, envelope.Version)
	}

	if envelope.ConnectionID != connectionID || envelope.Protocol != protocol {
		return LeaseRecord{}, ErrLeaseIdentityMismatch
	}

	sum := sha256.Sum256(envelope.Record)
	if envelope.Checksum != hex.EncodeToString(sum[:]) {
		return LeaseRecord{}, ErrLeaseChecksumMismatch
	}

	var record LeaseRecord
	if err := decodeStrictLeaseJSON(
		envelope.Record,
		func(decoder *json.Decoder) error {
			if err := decoder.Decode(&record); err != nil {
				return fmt.Errorf("decode record: %w", err)
			}

			return nil
		},
	); err != nil {
		return LeaseRecord{}, fmt.Errorf("decode lease record: %w", err)
	}

	if err := ValidateLeaseRecord(record); err != nil {
		return LeaseRecord{}, err
	}

	if record.ConnectionID != envelope.ConnectionID || record.Protocol != envelope.Protocol {
		return LeaseRecord{}, ErrLeaseEnvelopeMismatch
	}

	return record, nil
}

// ValidateLeaseRecord checks required identity,
// protocol, clock, and JSON payload invariants.
//
// Callstack: lease > [dhcp] > validate
//
// Called by:
//
//	EncodeLeaseRecord (lease_record.go)
//	DecodeLeaseRecord (lease_record.go)
//
// What it does:
//  1. Rejects empty connection, interface, hardware
//     address, or protocol identity fields.
//  2. Requires DHCPv4 or DHCPv6, a non-zero wall
//     time, a boot ID, non-negative uptime, and
//     valid JSON payload bytes.
//
// Example:
//
//	A record missing BootID fails with
//	ErrLeaseClockPayload before disk writes.
func ValidateLeaseRecord(record LeaseRecord) error {
	if record.ConnectionID == "" ||
		record.InterfaceName == "" ||
		len(record.LinkHardwareAddr) == 0 ||
		len(record.ProtocolIdentity) == 0 {
		return ErrLeaseIdentityIncomplete
	}

	if record.Protocol != LeaseProtocolDHCPv4 && record.Protocol != LeaseProtocolDHCPv6 {
		return ErrUnsupportedLeaseProtocol
	}

	if record.Clock.WallTime.IsZero() ||
		record.Clock.BootID == "" ||
		record.Clock.Uptime < 0 ||
		!json.Valid(record.Payload) {
		return ErrLeaseClockPayload
	}

	return nil
}

func decodeStrictLeaseJSON(
	data []byte,
	decode func(*json.Decoder) error,
) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decode(decoder); err != nil {
		return err
	}

	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		if err == nil {
			return ErrTrailingJSONValue
		}

		slog.Warn("dhcp: decode trailing lease JSON failed", "err", err)

		return fmt.Errorf("decode trailing data: %w", err)
	}

	return nil
}
