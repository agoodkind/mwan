package netlink

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"goodkind.io/mwan/core/connectionid"
)

// JournalReader reads raw journal bytes from path.
type JournalReader func(path string) ([]byte, error)

// JournalWriter writes raw journal bytes to path atomically.
type JournalWriter func(path string, content []byte, mode fs.FileMode) (bool, error)

// JournalIO groups injected journal persistence hooks so
// backends/netlink does not import backends/fs.
type JournalIO struct {
	Read  JournalReader
	Write JournalWriter
}

var (
	errJournalReaderRequired = errors.New("netlink journal reader is required")
	errJournalWriterRequired = errors.New("netlink journal writer is required")
)

func writeOwnedJournal[T ownedStaticJournal | ownedLinkState](
	path string,
	name string,
	journal T,
	writer JournalWriter,
) error {
	if writer == nil {
		return errJournalWriterRequired
	}

	data, err := json.Marshal(journal)
	if err != nil {
		slog.Warn(name+" encode failed", "path", path, "err", err)

		return fmt.Errorf("encode %s: %w", name, err)
	}

	if _, err := writer(path, append(data, '\n'), 0o600); err != nil {
		slog.Warn(name+" write failed", "path", path, "err", err)

		return fmt.Errorf("write %s: %w", name, err)
	}

	return nil
}

func syncOwnedDirectory(path, name, logName string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		slog.Warn(logName+" directory open failed", "path", path, "err", err)

		return fmt.Errorf("open %s directory: %w", name, err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		slog.Warn(logName+" directory sync failed", "path", path, "err", err)

		return fmt.Errorf("sync %s directory: %w", name, err)
	}

	return nil
}

func readOwnedJournal[T ownedLinkState | ownedStaticJournal | ownedKernelJournal](
	path string,
	journal *T,
	reader JournalReader,
) (bool, error) {
	if reader == nil {
		return false, errJournalReaderRequired
	}

	data, err := reader(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		slog.Warn("ownership journal read failed", "path", path, "error", err)

		return false, fmt.Errorf("read ownership journal %s: %w", path, err)
	}

	if err := json.Unmarshal(data, journal); err != nil {
		slog.Warn("ownership journal decode failed", "path", path, "error", err)

		return true, fmt.Errorf("decode ownership journal %s: %w", path, err)
	}

	return true, nil
}

var errReleaseJournalPathsNotAbsolute = errors.New(
	"release verification requires absolute links, addresses, and kernel policy journal paths",
)

// OwnedReleaseReceipts separates ordinary ownership from required NPT edge
// addresses.
type OwnedReleaseReceipts struct {
	LinksPresent        bool `json:"links_present"`
	AddressesPresent    bool `json:"addresses_present"`
	KernelPolicyPresent bool `json:"kernel_policy_present"`
	VirtualLinks        int  `json:"virtual_links"`
	Memberships         int  `json:"memberships"`
	OrdinaryObjects     int  `json:"ordinary_objects"`
	Promotions          int  `json:"promotions"`
	KernelFields        int  `json:"kernel_fields"`
	NPTEdges            int  `json:"npt_edges"`
	PreviousBoot        bool `json:"previous_boot"`
}

// Released reports whether all ordinary link, address, route, and kernel
// policy receipts for a connection have been cleared on the current boot.
//
// Scoped current-boot NPT edge receipts remain allowed because NPT edge
// addresses persist while a legacy provider retains an active NPTv6 policy.
//
// Example:
//
//	Input:  zero links, memberships, objects, promotions, and kernel fields
//	Output: true even when one current-boot NPT edge receipt remains.
func (receipts OwnedReleaseReceipts) Released() bool {
	return !receipts.PreviousBoot && receipts.VirtualLinks == 0 && receipts.Memberships == 0 &&
		receipts.OrdinaryObjects == 0 &&
		receipts.Promotions == 0 &&
		receipts.KernelFields == 0
}

func recordedEndpointRoutes(journal ownedStaticJournal, connID connectionid.ID) int {
	count := 0

	for _, record := range journal.EndpointRoutes {
		if record.ConnectionID == connID.String() {
			count++
		}
	}

	return count
}

// InspectOwnedRelease reads persisted link, address, and kernel policy
// journals for connID without running constructor boot normalization.
//
// All three journal paths must be absolute. It counts remaining virtual
// links, memberships, ordinary address/route objects, promotions, kernel
// fields, and NPT edges while flagging receipts from a previous boot.
//
// Example:
//
//	Input:  connID wan-isp1 with three absolute /var/lib/mwan journal paths
//	Output: OwnedReleaseReceipts summarizing remaining records for wan-isp1.
func InspectOwnedRelease(
	connID connectionid.ID,
	linksPath string,
	addressesPath string,
	kernelPath string,
	reader JournalReader,
) (OwnedReleaseReceipts, error) {
	result, err := inspectOwnedRelease(connID, linksPath, addressesPath, kernelPath, reader)
	if err != nil {
		slog.Warn("connection release inspection failed", "connection", connID, "error", err)
	}

	return result, err
}

func inspectOwnedRelease(
	connID connectionid.ID,
	linksPath string,
	addressesPath string,
	kernelPath string,
	reader JournalReader,
) (OwnedReleaseReceipts, error) {
	var result OwnedReleaseReceipts

	for _, path := range []string{linksPath, addressesPath, kernelPath} {
		if !filepath.IsAbs(path) {
			return result, errReleaseJournalPathsNotAbsolute
		}
	}

	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		slog.Warn("release boot ID read failed", "connection", connID, "error", err)

		return result, fmt.Errorf("read release boot ID: %w", err)
	}

	bootID := strings.TrimSpace(string(boot))
	var links ownedLinkState
	result.LinksPresent, err = readOwnedJournal(linksPath, &links, reader)
	if err != nil {
		return result, err
	}

	if record, found := links.Virtuals[connID.String()]; found {
		result.VirtualLinks++
		result.PreviousBoot = strings.TrimSpace(record.BootID) != bootID
	}

	if record, found := links.Memberships[connID.String()]; found {
		result.Memberships++
		result.PreviousBoot = result.PreviousBoot || strings.TrimSpace(record.MasterBoot) != bootID
	}

	var addresses ownedStaticJournal
	result.AddressesPresent, err = readOwnedJournal(addressesPath, &addresses, reader)
	if err != nil {
		return result, err
	}

	if err := validateScopedAddressRecords(addresses.Objects); err != nil {
		return result, err
	}

	for _, record := range addresses.Objects {
		if record.ConnectionID != connID.String() {
			continue
		}

		if record.Scope == nptEdgeScope {
			result.NPTEdges++
		} else {
			result.OrdinaryObjects++
		}

		result.PreviousBoot = result.PreviousBoot || strings.TrimSpace(addresses.BootID) != bootID
	}

	for _, record := range addresses.Promotion {
		if record.ConnectionID == connID.String() {
			result.Promotions++
			result.PreviousBoot = result.PreviousBoot ||
				strings.TrimSpace(addresses.BootID) != bootID
		}
	}

	endpointRoutes := recordedEndpointRoutes(addresses, connID)
	result.OrdinaryObjects += endpointRoutes
	result.PreviousBoot = result.PreviousBoot ||
		endpointRoutes != 0 && strings.TrimSpace(addresses.BootID) != bootID
	var kernel ownedKernelJournal
	result.KernelPolicyPresent, err = readOwnedJournal(kernelPath, &kernel, reader)
	if err != nil {
		return result, err
	}

	for _, field := range kernel.Fields {
		if field.ConnectionID == connID.String() {
			result.KernelFields++
			result.PreviousBoot = result.PreviousBoot || strings.TrimSpace(kernel.BootID) != bootID
		}
	}

	return result, nil
}
