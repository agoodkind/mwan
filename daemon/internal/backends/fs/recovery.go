package fs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	coredhcp "goodkind.io/mwan/core/dhcp"
	"goodkind.io/mwan/core/kernel/netpolicy"
	"goodkind.io/mwan/core/netstate"
)

// LeaseRecoveryStore saves assignments for validation after a restart.
type LeaseRecoveryStore struct {
	directory string
}

const maxRecoveryDirectoryEntries = 4096

var (
	errRecoveryStoreRequired      = errors.New("lease recovery store is required")
	errRecoveryConnectionRequired = errors.New("connection ID is required")
	errUnsupportedLeaseProtocol   = errors.New("unsupported lease protocol")
	errInvalidBootClockSnapshot   = errors.New("invalid boot clock snapshot")
	errDHCPv4LeaseNotAssigned     = errors.New("DHCPv4 lease is not assigned")
	errInvalidDHCPv4Assignment    = errors.New("invalid DHCPv4 assignment")
	errDHCPv4InterfaceRequired    = errors.New("DHCPv4 interface is required")
	errDHCPv4IdentityMismatch     = errors.New("DHCPv4 lease identity mismatch")
	errSavedDHCPv4Invalid         = errors.New("saved DHCPv4 assignment is invalid or expired")
	errInvalidDHCPv6Assignment    = errors.New("invalid DHCPv6 assignment")
	errDHCPv6InterfaceRequired    = errors.New("DHCPv6 interface is required")
	errDHCPv6IdentityMismatch     = errors.New("DHCPv6 lease identity mismatch")
	errDHCPv6ConfigMismatch       = errors.New("DHCPv6 lease configuration mismatch")
	errSavedDHCPv6Invalid         = errors.New("saved DHCPv6 assignment is invalid or expired")
	errRecoveryDirNotPrivate      = errors.New(
		"lease recovery directory must be a private directory",
	)
	errRecoveryDirTooManyEntries  = errors.New("lease recovery directory exceeds entry limit")
	errRecoveryNotRegularFile     = errors.New("lease recovery record is not a regular file")
	errRecoveryExceedsSizeLimit   = errors.New("lease recovery record exceeds size limit")
	errUnsupportedRecoveryVersion = errors.New("unsupported lease recovery record version")
	errRecoveryFilenameMismatch   = errors.New("lease recovery filename does not match identity")
)

type dhcpv4RecoveryPayload struct {
	IP         net.IP                `json:"ip"`
	PrefixLen  int                   `json:"prefix_len"`
	Gateway    net.IP                `json:"gateway"`
	Routes     []dhcpv4RecoveryRoute `json:"routes"`
	DNS        []netip.Addr          `json:"dns"`
	Server     net.IP                `json:"server"`
	LeaseTime  time.Duration         `json:"lease_time"`
	AcquiredAt time.Time             `json:"acquired_at"`
	RenewAt    time.Time             `json:"renew_at"`
	RebindAt   time.Time             `json:"rebind_at"`
	ExpiresAt  time.Time             `json:"expires_at"`
}

type dhcpv4RecoveryRoute struct {
	Destination *net.IPNet `json:"destination"`
	Gateway     net.IP     `json:"gateway"`
}

type dhcpv6RecoveryPrefix struct {
	Prefix         netip.Prefix `json:"prefix"`
	PreferredUntil time.Time    `json:"preferred_until"`
	ValidUntil     time.Time    `json:"valid_until"`
}

type dhcpv6RecoveryAddress struct {
	Address        netip.Addr `json:"address"`
	PreferredUntil time.Time  `json:"preferred_until"`
	ValidUntil     time.Time  `json:"valid_until"`
}

type dhcpv6RecoveryPayload struct {
	LinkName         string                  `json:"link_name"`
	LinkIndex        int                     `json:"link_index"`
	LinkHardwareAddr net.HardwareAddr        `json:"link_hardware_addr"`
	DUID             []byte                  `json:"duid"`
	IAID             uint32                  `json:"iaid"`
	IANAIAID         uint32                  `json:"iana_iaid"`
	ServerID         []byte                  `json:"server_id"`
	AcquiredAt       time.Time               `json:"acquired_at"`
	RenewAt          time.Time               `json:"renew_at"`
	RebindAt         time.Time               `json:"rebind_at"`
	IANARenewAt      time.Time               `json:"iana_renew_at"`
	IANARebindAt     time.Time               `json:"iana_rebind_at"`
	Prefixes         []dhcpv6RecoveryPrefix  `json:"prefixes"`
	Addresses        []dhcpv6RecoveryAddress `json:"addresses"`
	RequestAddress   bool                    `json:"request_address"`
	RequestPrefix    bool                    `json:"request_prefix"`
	Hint             netip.Prefix            `json:"hint"`
	WaitForRA        bool                    `json:"wait_for_ra"`
	UseDNS           bool                    `json:"use_dns"`
	DNS              []netip.Addr            `json:"dns"`
}

// NewLeaseRecoveryStore opens a private directory-backed LeaseRecoveryStore
// during daemon startup to persist DHCPv4 and DHCPv6 assignments across
// restarts.
//
// Callstack: startup > runtime > [fs] > recovery
//
// Called by:
//
//	Daemon runtime address backend wiring and protocol tests.
//
// What it does:
//  1. Validates that directory is an absolute, clean, non-root path.
//  2. Returns a LeaseRecoveryStore without creating directories.
//
// Example:
//
//	Opening /var/lib/mwan/leases prepares atomic persistence for
//	DHCPv4 and DHCPv6 lease recovery records.
func NewLeaseRecoveryStore(directory string) (*LeaseRecoveryStore, error) {
	if err := netpolicy.ValidateRecoveryDir(directory); err != nil {
		slog.Warn("invalid lease recovery directory", "dir", directory, "err", err)

		return nil, fmt.Errorf("validate lease recovery dir: %w", err)
	}

	return &LeaseRecoveryStore{directory: directory}, nil
}

func leaseClockNow(loading bool) (netpolicy.ClockSnapshot, error) {
	var wallTime time.Time
	if loading {
		wallTime = time.Now()
	}

	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		slog.Warn("read boot ID for lease recovery failed", "err", err)

		return netpolicy.ClockSnapshot{}, fmt.Errorf("read boot ID: %w", err)
	}

	uptime, err := leaseBootTime()
	if err != nil {
		return netpolicy.ClockSnapshot{}, err
	}

	if strings.TrimSpace(string(bootID)) == "" {
		return netpolicy.ClockSnapshot{}, errInvalidBootClockSnapshot
	}

	if !loading {
		wallTime = time.Now()
	}

	return netpolicy.ClockSnapshot{
		WallTime: wallTime,
		BootID:   strings.TrimSpace(string(bootID)),
		Uptime:   uptime,
	}, nil
}

func dhcpv6RecoveryValue(lease netstate.DHCPv6PDLease) dhcpv6RecoveryPayload {
	var payload dhcpv6RecoveryPayload
	payload.LinkName = lease.LinkName
	payload.LinkIndex = lease.LinkIndex
	payload.LinkHardwareAddr = lease.LinkHardwareAddr
	payload.DUID = lease.DUID
	payload.IAID = lease.IAID
	payload.IANAIAID = lease.IANAIAID
	payload.ServerID = lease.ServerID
	payload.AcquiredAt = lease.AcquiredAt
	payload.RenewAt = lease.RenewAt
	payload.RebindAt = lease.RebindAt
	payload.IANARenewAt = lease.IANARenewAt
	payload.IANARebindAt = lease.IANARebindAt
	payload.RequestAddress = lease.RequestAddress
	payload.RequestPrefix = lease.RequestPrefix
	payload.Hint = lease.Hint
	payload.WaitForRA = lease.WaitForRA
	payload.UseDNS = lease.UseDNS
	payload.DNS = lease.DNS

	payload.Prefixes = make([]dhcpv6RecoveryPrefix, len(lease.Prefixes))
	for idx, prefix := range lease.Prefixes {
		payload.Prefixes[idx] = dhcpv6RecoveryPrefix(prefix)
	}

	payload.Addresses = make([]dhcpv6RecoveryAddress, len(lease.Addresses))
	for idx, address := range lease.Addresses {
		payload.Addresses[idx] = dhcpv6RecoveryAddress(address)
	}

	return payload
}

func (payload dhcpv6RecoveryPayload) lease() netstate.DHCPv6PDLease {
	prefixes := make([]netstate.DelegatedPrefix, len(payload.Prefixes))
	for idx, prefix := range payload.Prefixes {
		prefixes[idx] = netstate.DelegatedPrefix(prefix)
	}

	addresses := make([]netstate.DelegatedAddress, len(payload.Addresses))
	for idx, address := range payload.Addresses {
		addresses[idx] = netstate.DelegatedAddress(address)
	}

	return netstate.DHCPv6PDLease{
		LinkName:         payload.LinkName,
		LinkIndex:        payload.LinkIndex,
		LinkHardwareAddr: payload.LinkHardwareAddr,
		DUID:             payload.DUID,
		IAID:             payload.IAID,
		IANAIAID:         payload.IANAIAID,
		ServerID:         payload.ServerID,
		AcquiredAt:       payload.AcquiredAt,
		RenewAt:          payload.RenewAt,
		RebindAt:         payload.RebindAt,
		IANARenewAt:      payload.IANARenewAt,
		IANARebindAt:     payload.IANARebindAt,
		Prefixes:         prefixes,
		Addresses:        addresses,
		RequestAddress:   payload.RequestAddress,
		RequestPrefix:    payload.RequestPrefix,
		Hint:             payload.Hint,
		WaitForRA:        payload.WaitForRA,
		UseDNS:           payload.UseDNS,
		DNS:              payload.DNS,
	}
}

func linkInfoFromNetInterface(link *net.Interface) coredhcp.LinkInfo {
	return coredhcp.LinkInfo{
		Index:        link.Index,
		Name:         link.Name,
		HardwareAddr: bytes.Clone(link.HardwareAddr),
		Up:           link.Flags&net.FlagUp != 0,
		Running:      link.Flags&net.FlagRunning != 0,
	}
}

// SaveDHCPv4 persists a validated active DHCPv4 lease for connectionID for
// INIT-REBOOT verification after a daemon restart.
//
// Callstack: dhcp > recovery > [fs] > SaveDHCPv4
//
// Called by:
//
//	Runtime address module lease store adapter on DHCPv4 bound events.
//
// What it does:
//  1. Verifies link hardware identity, active state, and unexpired deadlines.
//  2. Snapshots boot and wall clocks and writes a checksummed JSON envelope.
//
// Example:
//
//	Saving a bound 198.51.100.10/24 lease for wan-isp1 on enwan0 writes
//	a checksummed recovery file under the leases directory.
func (store *LeaseRecoveryStore) SaveDHCPv4(
	connectionID string,
	iface string,
	clientID []byte,
	lease netstate.LeaseInfo,
) error {
	path, err := store.leaseStore(connectionID, LeaseProtocolDHCPv4)
	if err != nil {
		return err
	}

	link, err := net.InterfaceByName(iface)
	if err != nil {
		slog.Warn("find DHCPv4 recovery interface failed", "iface", iface, "err", err)

		return fmt.Errorf("find DHCPv4 interface: %w", err)
	}

	clock, err := leaseClockNow(false)
	if err != nil {
		return err
	}

	if lease.State != netstate.LeaseBound &&
		lease.State != netstate.LeaseRenewing &&
		lease.State != netstate.LeaseRebinding {
		return errDHCPv4LeaseNotAssigned
	}

	if lease.IP.To4() == nil || lease.PrefixLen < 0 || lease.PrefixLen > 32 ||
		lease.LeaseTime <= 0 ||
		lease.AcquiredAt.IsZero() ||
		!lease.ExpiresAt.After(clock.WallTime) ||
		lease.ExpiresAt.Before(lease.AcquiredAt) ||
		lease.Err != nil ||
		!bytes.Equal(lease.LinkHardwareAddr, link.HardwareAddr) {
		return errInvalidDHCPv4Assignment
	}

	routes := make([]dhcpv4RecoveryRoute, len(lease.Routes))
	for idx, route := range lease.Routes {
		routes[idx] = dhcpv4RecoveryRoute(route)
	}

	payload, err := json.Marshal(dhcpv4RecoveryPayload{
		IP:         lease.IP,
		PrefixLen:  lease.PrefixLen,
		Gateway:    lease.Gateway,
		Routes:     routes,
		DNS:        lease.DNS,
		Server:     lease.Server,
		LeaseTime:  lease.LeaseTime,
		AcquiredAt: lease.AcquiredAt,
		RenewAt:    lease.RenewAt,
		RebindAt:   lease.RebindAt,
		ExpiresAt:  lease.ExpiresAt,
	})
	if err != nil {
		slog.Warn("encode DHCPv4 recovery assignment failed", "err", err)

		return fmt.Errorf("encode DHCPv4 assignment: %w", err)
	}

	return path.Save(LeaseRecord{
		ConnectionID:     connectionID,
		Protocol:         LeaseProtocolDHCPv4,
		InterfaceName:    iface,
		LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
		ProtocolIdentity: netpolicy.DHCPv4Identity(clientID, link.HardwareAddr),
		Clock:            clock,
		Payload:          payload,
	})
}

// LoadDHCPv4 loads and rebases a saved DHCPv4 assignment for connectionID
// on link during DHCPv4 client startup.
//
// Callstack: startup > recovery > [fs] > LoadDHCPv4
//
// Called by:
//
//	Runtime address module lease store adapter and protocol tests.
//
// What it does:
//  1. Verifies link identity, client identity, and monotonic clock progression.
//  2. Rebases lease deadlines and rejects expired or invalid records.
//
// Example:
//
//	Loading wan-isp1 on enwan0 after a 20s daemon restart shifts saved
//	deadlines forward by 20s in the current wall clock frame.
func (store *LeaseRecoveryStore) LoadDHCPv4(
	connectionID string,
	link *net.Interface,
	clientID []byte,
) (*netstate.LeaseInfo, error) {
	path, err := store.leaseStore(connectionID, LeaseProtocolDHCPv4)
	if err != nil {
		return nil, err
	}

	if link == nil {
		return nil, errDHCPv4InterfaceRequired
	}

	record, err := path.Load(connectionID, LeaseProtocolDHCPv4)
	if err != nil {
		return nil, err
	}

	if record.InterfaceName != link.Name ||
		!bytes.Equal(record.LinkHardwareAddr, link.HardwareAddr) ||
		!bytes.Equal(
			record.ProtocolIdentity,
			netpolicy.DHCPv4Identity(clientID, link.HardwareAddr),
		) {
		return nil, errDHCPv4IdentityMismatch
	}

	var payload dhcpv4RecoveryPayload
	if err := netpolicy.DecodeStrictJSON(
		record.Payload,
		func(decoder *json.Decoder) error { return decoder.Decode(&payload) },
	); err != nil {
		slog.Warn("decode DHCPv4 recovery assignment failed", "err", err)

		return nil, fmt.Errorf("decode DHCPv4 assignment: %w", err)
	}

	current, err := leaseClockNow(true)
	if err != nil {
		return nil, err
	}

	elapsed, err := netpolicy.LeaseElapsed(record.Clock, current)
	if err != nil {
		slog.Warn(
			"compute DHCPv4 lease elapsed time failed",
			"connection",
			connectionID,
			"err",
			err,
		)

		return nil, fmt.Errorf("compute DHCPv4 lease elapsed time: %w", err)
	}

	return buildRebasedDHCPv4Lease(link, payload, record.Clock, current, elapsed)
}

func buildRebasedDHCPv4Lease(
	link *net.Interface,
	payload dhcpv4RecoveryPayload,
	saved netpolicy.ClockSnapshot,
	current netpolicy.ClockSnapshot,
	elapsed time.Duration,
) (*netstate.LeaseInfo, error) {
	routes := make([]netstate.LeaseRoute, len(payload.Routes))
	for idx, route := range payload.Routes {
		routes[idx] = netstate.LeaseRoute(route)
	}

	lease := &netstate.LeaseInfo{
		State:             netstate.LeaseBound,
		LinkIndex:         link.Index,
		LinkHardwareAddr:  bytes.Clone(link.HardwareAddr),
		InvalidationEpoch: 0,
		Err:               nil,
		IP:                payload.IP,
		PrefixLen:         payload.PrefixLen,
		Gateway:           payload.Gateway,
		Routes:            routes,
		DNS:               payload.DNS,
		Server:            payload.Server,
		LeaseTime:         payload.LeaseTime,
		AcquiredAt:        netpolicy.RebaseDeadline(payload.AcquiredAt, saved, current, elapsed),
		RenewAt:           netpolicy.RebaseDeadline(payload.RenewAt, saved, current, elapsed),
		RebindAt:          netpolicy.RebaseDeadline(payload.RebindAt, saved, current, elapsed),
		ExpiresAt:         netpolicy.RebaseDeadline(payload.ExpiresAt, saved, current, elapsed),
	}
	if lease.IP.To4() == nil || lease.PrefixLen < 0 || lease.PrefixLen > 32 ||
		lease.LeaseTime <= 0 ||
		lease.AcquiredAt.IsZero() ||
		lease.AcquiredAt.After(current.WallTime) ||
		!lease.ExpiresAt.After(current.WallTime) ||
		lease.ExpiresAt.Before(lease.AcquiredAt) {
		return nil, errSavedDHCPv4Invalid
	}

	return lease, nil
}

// SaveDHCPv6 persists a validated active DHCPv6 assignment for connectionID
// for Confirm/Rebind verification after a daemon restart.
//
// Callstack: dhcp > recovery > [fs] > SaveDHCPv6
//
// Called by:
//
//	Runtime address module lease store adapter on DHCPv6 lease updates.
//
// What it does:
//  1. Verifies link compatibility and unexpired validity.
//  2. Writes an atomic checksummed record under the leases directory.
//
// Example:
//
//	Saving a delegated /56 prefix for wan-isp1 on enwan0 persists a
//	checksummed recovery file to disk.
func (store *LeaseRecoveryStore) SaveDHCPv6(
	connectionID string,
	lease netstate.DHCPv6PDLease,
) error {
	path, err := store.leaseStore(connectionID, LeaseProtocolDHCPv6)
	if err != nil {
		return err
	}

	link, err := net.InterfaceByName(lease.LinkName)
	if err != nil {
		slog.Warn("find DHCPv6 recovery interface failed", "iface", lease.LinkName, "err", err)

		return fmt.Errorf("find DHCPv6 interface: %w", err)
	}

	clock, err := leaseClockNow(false)
	if err != nil {
		return err
	}

	cfg := netstate.DHCPv6PDConfig{
		Iface:          lease.LinkName,
		DUID:           lease.DUID,
		IAID:           lease.IAID,
		IANAIAID:       lease.IANAIAID,
		RequestAddress: lease.RequestAddress,
		RequestPrefix:  lease.RequestPrefix,
		Hint:           lease.Hint,
		WaitForRA:      lease.WaitForRA,
		CachedLease:    nil,
		UseDNS:         lease.UseDNS,
	}
	linkInfo := linkInfoFromNetInterface(link)
	if len(lease.DUID) == 0 ||
		!coredhcp.CompatibleDHCPv6Lease(cfg, linkInfo, lease, clock.WallTime) ||
		!coredhcp.LatestDHCPv6Validity(lease).After(clock.WallTime) {
		return errInvalidDHCPv6Assignment
	}

	lease.LinkIndex = 0
	payload, err := json.Marshal(dhcpv6RecoveryValue(lease))
	if err != nil {
		slog.Warn("encode DHCPv6 recovery assignment failed", "err", err)

		return fmt.Errorf("encode DHCPv6 assignment: %w", err)
	}

	return path.Save(LeaseRecord{
		ConnectionID:     connectionID,
		Protocol:         LeaseProtocolDHCPv6,
		InterfaceName:    link.Name,
		LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
		ProtocolIdentity: bytes.Clone(lease.DUID),
		Clock:            clock,
		Payload:          payload,
	})
}

// LoadDHCPv6 loads and rebases a saved DHCPv6 assignment for connectionID
// on link during DHCPv6 client startup.
//
// Callstack: startup > recovery > [fs] > LoadDHCPv6
//
// Called by:
//
//	Runtime address module lease store adapter on DHCPv6 startup.
//
// What it does:
//  1. Verifies link identity, DUID, IAID, and request flags against cfg.
//  2. Rebases all lease and prefix/address lifetimes using elapsed time.
//
// Example:
//
//	Loading wan-isp1 on enwan0 after a 15s restart returns a rebased
//	DHCPv6PDLease with remaining lifetimes shifted by 15s.
func (store *LeaseRecoveryStore) LoadDHCPv6(
	connectionID string,
	link *net.Interface,
	cfg netstate.DHCPv6PDConfig,
) (*netstate.DHCPv6PDLease, error) {
	path, err := store.leaseStore(connectionID, LeaseProtocolDHCPv6)
	if err != nil {
		return nil, err
	}

	if link == nil {
		return nil, errDHCPv6InterfaceRequired
	}

	record, err := path.Load(connectionID, LeaseProtocolDHCPv6)
	if err != nil {
		return nil, err
	}

	if record.InterfaceName != link.Name ||
		!bytes.Equal(record.LinkHardwareAddr, link.HardwareAddr) ||
		!bytes.Equal(record.ProtocolIdentity, cfg.DUID) ||
		cfg.Iface != link.Name {
		return nil, errDHCPv6IdentityMismatch
	}

	var payload dhcpv6RecoveryPayload
	if err := netpolicy.DecodeStrictJSON(
		record.Payload,
		func(decoder *json.Decoder) error { return decoder.Decode(&payload) },
	); err != nil {
		slog.Warn("decode DHCPv6 recovery assignment failed", "err", err)

		return nil, fmt.Errorf("decode DHCPv6 assignment: %w", err)
	}

	lease := payload.lease()
	if !dhcpv6RecoveryConfigMatches(lease, record.ProtocolIdentity, cfg) {
		return nil, errDHCPv6ConfigMismatch
	}

	current, err := leaseClockNow(true)
	if err != nil {
		return nil, err
	}

	elapsed, err := netpolicy.LeaseElapsed(record.Clock, current)
	if err != nil {
		slog.Warn(
			"compute DHCPv6 lease elapsed time failed",
			"connection",
			connectionID,
			"err",
			err,
		)

		return nil, fmt.Errorf("compute DHCPv6 lease elapsed time: %w", err)
	}

	rebaseDHCPv6Lease(&lease, record.Clock, current, elapsed)
	lease.LinkIndex = link.Index
	linkInfo := linkInfoFromNetInterface(link)

	if !coredhcp.LatestDHCPv6Validity(lease).After(current.WallTime) ||
		!coredhcp.CompatibleDHCPv6Lease(cfg, linkInfo, lease, current.WallTime) {
		return nil, errSavedDHCPv6Invalid
	}

	return &lease, nil
}

// Delete removes one saved DHCPv4 or DHCPv6 recovery record for
// connectionID when a lease expires or is withdrawn.
//
// Callstack: recovery > [fs] > Delete
//
// Called by:
//
//	Runtime address module lease store adapter on lease expiry.
//
// What it does:
//  1. Resolves the hashed filename and removes the record file.
//
// Example:
//
//	Deleting connection wan-isp1 protocol dhcpv4 removes its persisted
//	recovery file from disk.
func (store *LeaseRecoveryStore) Delete(connectionID string, protocol LeaseProtocol) error {
	path, err := store.leaseStore(connectionID, protocol)
	if err != nil {
		return err
	}

	return path.Delete()
}

// Has checks whether a valid saved recovery record exists for connectionID
// and protocol without requiring the kernel interface to be present.
//
// Callstack: startup > recovery > [fs] > Has
//
// Called by:
//
//	Startup and protocol recovery checks.
//
// What it does:
//  1. Loads the record and returns false when absent.
//
// Example:
//
//	Checking wan-isp1 protocol dhcpv6 returns true when a valid
//	checksummed recovery record exists on disk.
func (store *LeaseRecoveryStore) Has(connectionID string, protocol LeaseProtocol) (bool, error) {
	path, err := store.leaseStore(connectionID, protocol)
	if err != nil {
		return false, err
	}

	if _, err := path.Load(connectionID, protocol); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}

		return false, err
	}

	return true, nil
}

// PruneUnconfigured deletes valid recovery records absent from active when
// configuration reload removes managed WAN connections.
//
// Callstack: reload > recovery > [fs] > PruneUnconfigured
//
// Called by:
//
//	Runtime address module lease store adapter during config reload.
//
// What it does:
//  1. Verifies the store directory is a private 0700 directory.
//  2. Deletes valid records not in active and retains corrupt entries.
//
// Example:
//
//	Pruning with active connection wan-isp1 deletes wan-backup records
//	while retaining wan-isp1 records.
func (store *LeaseRecoveryStore) PruneUnconfigured(active map[string]bool) error {
	if store == nil || store.directory == "" {
		return errRecoveryStoreRequired
	}

	info, err := os.Lstat(store.directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		slog.Warn("inspect lease recovery directory failed", "err", err)

		return fmt.Errorf("inspect lease recovery directory: %w", err)
	}

	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != leaseDirMode {
		return errRecoveryDirNotPrivate
	}

	directory, err := os.Open(store.directory)
	if err != nil {
		slog.Warn("open lease recovery directory failed", "err", err)

		return fmt.Errorf("open lease recovery directory: %w", err)
	}
	defer directory.Close()

	entries, err := directory.ReadDir(maxRecoveryDirectoryEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		slog.Warn("list lease recovery directory failed", "err", err)

		return fmt.Errorf("list lease recovery directory: %w", err)
	}

	if len(entries) > maxRecoveryDirectoryEntries {
		slog.Warn(
			"lease recovery directory exceeds entry limit",
			"limit",
			maxRecoveryDirectoryEntries,
			"err",
			errRecoveryDirTooManyEntries,
		)

		return fmt.Errorf("%w: %d", errRecoveryDirTooManyEntries, maxRecoveryDirectoryEntries)
	}

	var failures []error

	for _, entry := range entries {
		if err := store.pruneRecord(entry.Name(), active); err != nil {
			slog.Warn("lease recovery record retained", "file", entry.Name(), "err", err)
			failures = append(failures, fmt.Errorf("%s: %w", entry.Name(), err))
		}
	}

	return errors.Join(failures...)
}

func (store *LeaseRecoveryStore) leaseStore(
	connectionID string,
	protocol LeaseProtocol,
) (*LeaseStore, error) {
	if store == nil || store.directory == "" {
		return nil, errRecoveryStoreRequired
	}

	if connectionID == "" {
		return nil, errRecoveryConnectionRequired
	}

	if protocol != LeaseProtocolDHCPv4 && protocol != LeaseProtocolDHCPv6 {
		return nil, errUnsupportedLeaseProtocol
	}

	filename := netpolicy.RecoveryFilename(connectionID, string(protocol))

	return NewLeaseStore(filepath.Join(store.directory, filename)), nil
}

func dhcpv6RecoveryConfigMatches(
	lease netstate.DHCPv6PDLease,
	protocolIdentity []byte,
	cfg netstate.DHCPv6PDConfig,
) bool {
	return lease.LinkIndex == 0 &&
		bytes.Equal(lease.DUID, protocolIdentity) &&
		lease.IAID == cfg.IAID &&
		lease.IANAIAID == cfg.IANAIAID &&
		lease.RequestAddress == cfg.RequestAddress &&
		lease.RequestPrefix == cfg.RequestPrefix &&
		lease.Hint == cfg.Hint &&
		lease.WaitForRA == cfg.WaitForRA &&
		lease.UseDNS == cfg.UseDNS
}

func rebaseDHCPv6Lease(
	lease *netstate.DHCPv6PDLease,
	saved netpolicy.ClockSnapshot,
	current netpolicy.ClockSnapshot,
	elapsed time.Duration,
) {
	lease.AcquiredAt = netpolicy.RebaseDeadline(lease.AcquiredAt, saved, current, elapsed)
	lease.RenewAt = netpolicy.RebaseDeadline(lease.RenewAt, saved, current, elapsed)
	lease.RebindAt = netpolicy.RebaseDeadline(lease.RebindAt, saved, current, elapsed)
	lease.IANARenewAt = netpolicy.RebaseDeadline(lease.IANARenewAt, saved, current, elapsed)
	lease.IANARebindAt = netpolicy.RebaseDeadline(lease.IANARebindAt, saved, current, elapsed)

	for idx := range lease.Prefixes {
		lease.Prefixes[idx].PreferredUntil = netpolicy.RebaseDeadline(
			lease.Prefixes[idx].PreferredUntil,
			saved,
			current,
			elapsed,
		)
		lease.Prefixes[idx].ValidUntil = netpolicy.RebaseDeadline(
			lease.Prefixes[idx].ValidUntil,
			saved,
			current,
			elapsed,
		)
	}

	for idx := range lease.Addresses {
		lease.Addresses[idx].PreferredUntil = netpolicy.RebaseDeadline(
			lease.Addresses[idx].PreferredUntil,
			saved,
			current,
			elapsed,
		)
		lease.Addresses[idx].ValidUntil = netpolicy.RebaseDeadline(
			lease.Addresses[idx].ValidUntil,
			saved,
			current,
			elapsed,
		)
	}
}

func (store *LeaseRecoveryStore) pruneRecord(name string, active map[string]bool) error {
	if _, err := netpolicy.ParseRecoveryFilename(name); err != nil {
		slog.Warn("invalid lease recovery filename", "file", name, "err", err)

		return fmt.Errorf("parse lease recovery filename %s: %w", name, err)
	}

	path := filepath.Join(store.directory, name)
	info, err := os.Lstat(path)
	if err != nil {
		slog.Warn("inspect lease recovery record failed", "path", path, "err", err)

		return fmt.Errorf("inspect lease recovery record: %w", err)
	}

	if !info.Mode().IsRegular() {
		return errRecoveryNotRegularFile
	}

	file, err := os.Open(path)
	if err != nil {
		slog.Warn("open lease recovery record failed", "path", path, "err", err)

		return fmt.Errorf("open lease recovery record: %w", err)
	}

	data, readErr := io.ReadAll(io.LimitReader(file, MaxLeaseRecordSize+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		slog.Warn(
			"read lease recovery record failed",
			"path",
			path,
			"read_err",
			readErr,
			"close_err",
			closeErr,
		)

		return errors.Join(readErr, closeErr)
	}

	if len(data) > MaxLeaseRecordSize {
		return errRecoveryExceedsSizeLimit
	}

	var envelope LeaseRecordEnvelope
	if err := netpolicy.DecodeStrictJSON(
		data,
		func(decoder *json.Decoder) error { return decoder.Decode(&envelope) },
	); err != nil {
		slog.Warn("decode lease recovery envelope failed", "path", path, "err", err)

		return fmt.Errorf("decode lease recovery envelope %s: %w", path, err)
	}

	if envelope.Version != LeaseRecordVersion {
		return errUnsupportedRecoveryVersion
	}

	leaseStore, err := store.leaseStore(envelope.ConnectionID, envelope.Protocol)
	if err != nil {
		return err
	}

	if filepath.Base(leaseStore.Path()) != name {
		return errRecoveryFilenameMismatch
	}

	if _, err := leaseStore.Load(envelope.ConnectionID, envelope.Protocol); err != nil {
		return err
	}

	if active[envelope.ConnectionID] {
		return nil
	}

	return leaseStore.Delete()
}
