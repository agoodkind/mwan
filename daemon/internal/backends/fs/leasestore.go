package fs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"

	"goodkind.io/mwan/core/kernel/netpolicy"
	"goodkind.io/mwan/core/netstate"
)

const (
	// LeaseRecordVersion is the envelope schema
	// version written by LeaseStore.
	LeaseRecordVersion = 1
	// MaxLeaseRecordSize caps envelope size on
	// disk in bytes.
	MaxLeaseRecordSize = 1048576
	leaseDirMode       = 0o700
	leaseFileMode      = 0o600
)

// LeaseProtocol identifies the DHCP protocol
// stored in a lease record envelope.
type LeaseProtocol = netstate.LeaseProtocol

const (
	// LeaseProtocolDHCPv4 marks a DHCPv4 record.
	LeaseProtocolDHCPv4 LeaseProtocol = netstate.LeaseProtocolDHCPv4
	// LeaseProtocolDHCPv6 marks a DHCPv6 record.
	LeaseProtocolDHCPv6 LeaseProtocol = netstate.LeaseProtocolDHCPv6
)

var (
	errLeaseStoreRequired      = errors.New("lease store is required")
	errLeaseRecordTooLarge     = errors.New("lease record exceeds maximum size")
	errUnsupportedLeaseVersion = errors.New("unsupported lease record version")
	errLeaseIdentityMismatch   = errors.New("lease record identity mismatch")
	errLeaseChecksumMismatch   = errors.New("lease record checksum mismatch")
	errLeaseEnvelopeMismatch   = errors.New("lease record envelope identity mismatch")
	errLeasePathNotAbsolute    = errors.New("absolute lease record path is required")
	errLeaseDirNotDirectory    = errors.New("lease directory path component is not a directory")
	errLeaseDirModeInvalid     = errors.New("lease directory must have mode 0700")
	errLeaseIdentityIncomplete = errors.New("lease record identity is incomplete")
	errLeaseClockPayload       = errors.New("lease record clock or payload is invalid")
	errUnsupportedProtocol     = errors.New("unsupported lease protocol")
)

// LeaseRecord stores identity, clock, and protocol
// payload data for restart lease validation.
type LeaseRecord struct {
	ConnectionID     string                  `json:"connection_id"`
	Protocol         LeaseProtocol           `json:"protocol"`
	InterfaceName    string                  `json:"interface_name"`
	LinkHardwareAddr net.HardwareAddr        `json:"link_hardware_addr"`
	ProtocolIdentity []byte                  `json:"protocol_identity"`
	Clock            netpolicy.ClockSnapshot `json:"clock"`
	Payload          json.RawMessage         `json:"payload"`
}

// LeaseRecordEnvelope wraps a checksummed
// LeaseRecord JSON payload on disk.
type LeaseRecordEnvelope struct {
	Version      int             `json:"version"`
	ConnectionID string          `json:"connection_id"`
	Protocol     LeaseProtocol   `json:"protocol"`
	Checksum     string          `json:"checksum"`
	Record       json.RawMessage `json:"record"`
}

// LeaseStore persists one checksummed lease record
// atomically at a caller-supplied path.
type LeaseStore struct {
	mu   sync.Mutex
	path string
}

// NewLeaseStore binds a LeaseStore to path without
// performing filesystem I/O.
//
// Callstack: startup > recovery > [NewLeaseStore]
//
// Called by:
//
//	LeaseRecoveryStore when binding one record file.
//
// What it does:
//  1. Stores path and initializes the mutex. Path
//     validation runs during Save, Load, and Delete.
//
// Example:
//
//	Binding /var/lib/mwan/leases/abc.json prepares
//	persistence for one connection record.
func NewLeaseStore(path string) *LeaseStore {
	return &LeaseStore{
		mu:   sync.Mutex{},
		path: path,
	}
}

// Path returns the configured record file path.
//
// Callstack: recovery > [LeaseStore.Path]
//
// Called by:
//
//	LeaseRecoveryStore during record pruning.
//
// What it does:
//  1. Returns the immutable file path supplied at
//     construction.
//
// Example:
//
//	Prune checks the stored base filename against
//	each directory entry name.
func (store *LeaseStore) Path() string {
	return store.path
}

// Save writes record atomically inside a SHA-256
// checksummed envelope and syncs the parent
// directory.
//
// Callstack: dhcp > recovery > [LeaseStore.Save]
//
// Called by:
//
//	LeaseRecoveryStore DHCPv4 and DHCPv6 save paths.
//
// Calls:
//
//	Write and prepareDirectory in this package.
//
// What it does:
//  1. Validates the path and record fields.
//  2. Encodes the record and wraps it with a
//     SHA-256 checksum inside LeaseRecordEnvelope.
//  3. Ensures the parent directory exists with mode
//     0700 and atomically replaces the file via Write.
//
// Example:
//
//	Saving an active DHCPv4 lease writes a 0600
//	envelope file under /var/lib/mwan/leases.
func (store *LeaseStore) Save(record LeaseRecord) error {
	if store == nil {
		return errLeaseStoreRequired
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.validatePath(); err != nil {
		return err
	}

	if err := validateLeaseRecord(record); err != nil {
		return err
	}

	encodedRecord, err := json.Marshal(record)
	if err != nil {
		return leaseStoreError("encode lease record", err)
	}

	sum := sha256.Sum256(encodedRecord)
	envelope := LeaseRecordEnvelope{
		Version:      LeaseRecordVersion,
		ConnectionID: record.ConnectionID,
		Protocol:     record.Protocol,
		Checksum:     hex.EncodeToString(sum[:]),
		Record:       encodedRecord,
	}
	encodedEnvelope, err := json.Marshal(envelope)
	if err != nil {
		return leaseStoreError("encode lease envelope", err)
	}

	if len(encodedEnvelope) > MaxLeaseRecordSize {
		slog.Warn(
			"lease record exceeds size limit",
			"limit",
			MaxLeaseRecordSize,
			"err",
			errLeaseRecordTooLarge,
		)

		return fmt.Errorf("%w: %d bytes", errLeaseRecordTooLarge, MaxLeaseRecordSize)
	}

	if err := store.prepareDirectory(); err != nil {
		return err
	}

	if _, err := Write(store.path, encodedEnvelope, leaseFileMode); err != nil {
		return leaseStoreError("write lease record", err)
	}

	slog.Debug("lease record saved", "path", store.path)

	return nil
}

// Load reads and verifies the saved LeaseRecord for
// connectionID and protocol.
//
// Callstack: startup > recovery > [LeaseStore.Load]
//
// Called by:
//
//	LeaseRecoveryStore DHCPv4 and DHCPv6 load paths.
//
// Calls:
//
//	DecodeStrictJSON in core/kernel/netpolicy.
//
// What it does:
//  1. Reads up to MaxLeaseRecordSize+1 bytes and
//     returns [os.ErrNotExist] when absent.
//  2. Strictly decodes the envelope, verifies
//     version, identity, and SHA-256 checksum.
//  3. Strictly decodes and validates the inner
//     LeaseRecord.
//
// Example:
//
//	A tampered record fails checksum verification
//	with errLeaseChecksumMismatch.
func (store *LeaseStore) Load(
	connectionID string,
	protocol LeaseProtocol,
) (LeaseRecord, error) {
	if store == nil {
		return LeaseRecord{}, errLeaseStoreRequired
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.validatePath(); err != nil {
		return LeaseRecord{}, err
	}

	data, err := readBoundedLeaseFile(store.path)
	if err != nil {
		return LeaseRecord{}, err
	}

	var envelope LeaseRecordEnvelope
	if err := netpolicy.DecodeStrictJSON(
		data,
		func(decoder *json.Decoder) error {
			if err := decoder.Decode(&envelope); err != nil {
				return leaseStoreError("decode envelope", err)
			}

			return nil
		},
	); err != nil {
		return LeaseRecord{}, leaseStoreError("decode lease envelope", err)
	}

	if envelope.Version != LeaseRecordVersion {
		slog.Warn(
			"unsupported lease record version",
			"version",
			envelope.Version,
			"err",
			errUnsupportedLeaseVersion,
		)

		return LeaseRecord{}, fmt.Errorf("%w: %d", errUnsupportedLeaseVersion, envelope.Version)
	}

	if envelope.ConnectionID != connectionID ||
		envelope.Protocol != protocol {
		return LeaseRecord{}, errLeaseIdentityMismatch
	}

	sum := sha256.Sum256(envelope.Record)
	if envelope.Checksum != hex.EncodeToString(sum[:]) {
		return LeaseRecord{}, errLeaseChecksumMismatch
	}

	var record LeaseRecord
	if err := netpolicy.DecodeStrictJSON(
		envelope.Record,
		func(decoder *json.Decoder) error {
			if err := decoder.Decode(&record); err != nil {
				return leaseStoreError("decode record", err)
			}

			return nil
		},
	); err != nil {
		return LeaseRecord{}, leaseStoreError("decode lease record", err)
	}

	if err := validateLeaseRecord(record); err != nil {
		return LeaseRecord{}, err
	}

	if record.ConnectionID != envelope.ConnectionID ||
		record.Protocol != envelope.Protocol {
		return LeaseRecord{}, errLeaseEnvelopeMismatch
	}

	slog.Debug("lease record loaded", "path", store.path)

	return record, nil
}

func readBoundedLeaseFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}

		return nil, leaseStoreError("open lease record", err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, MaxLeaseRecordSize+1))
	if err != nil {
		return nil, leaseStoreError("read lease record", err)
	}

	if len(data) > MaxLeaseRecordSize {
		slog.Warn(
			"lease record exceeds size limit",
			"limit",
			MaxLeaseRecordSize,
			"err",
			errLeaseRecordTooLarge,
		)

		return nil, fmt.Errorf("%w: %d bytes", errLeaseRecordTooLarge, MaxLeaseRecordSize)
	}

	return data, nil
}

// Delete removes the lease record file and syncs
// its parent directory.
//
// Callstack: recovery > [LeaseStore.Delete]
//
// Called by:
//
//	LeaseRecoveryStore delete and prune paths.
//
// Calls:
//
//	SyncDir in this package.
//
// What it does:
//  1. Validates path, removes the file, and returns
//     [os.ErrNotExist] when already absent.
//  2. Syncs the parent directory after removal.
//
// Example:
//
//	Pruning an expired WAN lease deletes its JSON
//	file and fsyncs the lease directory.
func (store *LeaseStore) Delete() error {
	if store == nil {
		return errLeaseStoreRequired
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.validatePath(); err != nil {
		return err
	}

	if err := os.Remove(store.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.ErrNotExist
		}

		return leaseStoreError("remove lease record", err)
	}

	if err := SyncDir(store.path, "lease"); err != nil {
		return err
	}

	slog.Debug("lease record deleted", "path", store.path)

	return nil
}

func (store *LeaseStore) validatePath() error {
	if store.path == "" ||
		!filepath.IsAbs(store.path) ||
		store.path != filepath.Clean(store.path) ||
		filepath.Base(store.path) == string(filepath.Separator) {
		return errLeasePathNotAbsolute
	}

	leafDirectory := filepath.Dir(store.path)
	for directory := leafDirectory; ; directory = filepath.Dir(directory) {
		info, err := os.Lstat(directory)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) ||
				directory != leafDirectory {
				return leaseStoreError("inspect lease directory path", err)
			}
		} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			slog.Warn(
				"lease path component is not a directory",
				"dir",
				directory,
				"err",
				errLeaseDirNotDirectory,
			)

			return fmt.Errorf("%w: %q", errLeaseDirNotDirectory, directory)
		}

		if directory == filepath.Dir(directory) {
			break
		}
	}

	return nil
}

func (store *LeaseStore) prepareDirectory() error {
	directory := filepath.Dir(store.path)
	info, err := os.Lstat(directory)
	created := false
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(directory, leaseDirMode); err != nil {
			return leaseStoreError("create lease directory", err)
		}

		created = true
		if err := os.Chmod(directory, leaseDirMode); err != nil {
			return leaseStoreError("set lease directory permissions", err)
		}

		info, err = os.Lstat(directory)
	}

	if err != nil {
		return leaseStoreError("inspect lease directory", err)
	}

	if info.Mode()&os.ModeSymlink != 0 ||
		!info.IsDir() ||
		info.Mode().Perm() != leaseDirMode {
		return errLeaseDirModeInvalid
	}

	if created {
		return SyncDir(directory, "lease")
	}

	return nil
}

func validateLeaseRecord(record LeaseRecord) error {
	if record.ConnectionID == "" ||
		record.InterfaceName == "" ||
		len(record.LinkHardwareAddr) == 0 ||
		len(record.ProtocolIdentity) == 0 {
		return errLeaseIdentityIncomplete
	}

	if record.Protocol != LeaseProtocolDHCPv4 &&
		record.Protocol != LeaseProtocolDHCPv6 {
		return errUnsupportedProtocol
	}

	if record.Clock.WallTime.IsZero() ||
		record.Clock.BootID == "" ||
		record.Clock.Uptime < 0 ||
		!json.Valid(record.Payload) {
		return errLeaseClockPayload
	}

	return nil
}

func leaseStoreError(operation string, err error) error {
	return &leaseStoreOperationError{
		operation: operation,
		cause:     err,
	}
}

type leaseStoreOperationError struct {
	operation string
	cause     error
}

func (failure *leaseStoreOperationError) Error() string {
	return failure.operation + ": " + failure.cause.Error()
}

func (failure *leaseStoreOperationError) Unwrap() error {
	return failure.cause
}
