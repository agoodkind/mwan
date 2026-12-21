package netif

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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LeaseRecoveryStore saves assignments for validation after a restart.
type LeaseRecoveryStore struct {
	directory string
}

const maxRecoveryDirectoryEntries = 4096

var (
	errRecoveryDirRequired = errors.New(
		"absolute clean lease recovery directory is required",
	)
	errRecoveryStoreRequired      = errors.New("lease recovery store is required")
	errRecoveryConnectionRequired = errors.New("connection ID is required")
	errUnsupportedLeaseProtocol   = errors.New("unsupported lease protocol")
	errInvalidBootClockSnapshot   = errors.New("invalid boot clock snapshot")
	errInvalidLeaseClockSnapshot  = errors.New("invalid lease clock snapshot")
	errLeaseUptimeBackward        = errors.New("lease uptime moved backward")
	errLeaseWallClockBackward     = errors.New("lease wall clock moved backward")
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
	errUnknownRecoveryFilename    = errors.New("unknown lease recovery filename")
	errInvalidRecoveryFilename    = errors.New("invalid lease recovery filename")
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
// It requires directory to be an absolute, clean, non-root path and returns
// errRecoveryDirRequired without creating directories when validation fails.
//
// Example:
//
//	Input:  directory "/var/lib/mwan/leases" on daemon startup
//	Output: LeaseRecoveryStore ready to save and rebase DHCP leases.
func NewLeaseRecoveryStore(directory string) (*LeaseRecoveryStore, error) {
	if directory == "" || !filepath.IsAbs(directory) || directory != filepath.Clean(directory) ||
		directory == string(filepath.Separator) {
		return nil, errRecoveryDirRequired
	}

	return &LeaseRecoveryStore{directory: directory}, nil
}

func leaseClockNow(loading bool) (LeaseClockSnapshot, error) {
	var wallTime time.Time
	if loading {
		wallTime = (realClock{}).Now()
	}

	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		slog.Warn("read boot ID for lease recovery failed", "err", err)

		return LeaseClockSnapshot{}, fmt.Errorf("read boot ID: %w", err)
	}

	uptime, err := leaseBootTime()
	if err != nil {
		return LeaseClockSnapshot{}, err
	}

	if strings.TrimSpace(string(bootID)) == "" {
		return LeaseClockSnapshot{}, errInvalidBootClockSnapshot
	}

	if !loading {
		wallTime = (realClock{}).Now()
	}

	return LeaseClockSnapshot{
		WallTime: wallTime,
		BootID:   strings.TrimSpace(string(bootID)),
		Uptime:   uptime,
	}, nil
}

func leaseElapsed(saved, current LeaseClockSnapshot) (time.Duration, error) {
	if saved.WallTime.IsZero() || saved.BootID == "" || saved.Uptime < 0 || current.Uptime < 0 {
		return 0, errInvalidLeaseClockSnapshot
	}

	if saved.BootID == current.BootID {
		if current.Uptime < saved.Uptime {
			return 0, errLeaseUptimeBackward
		}

		return current.Uptime - saved.Uptime, nil
	}

	if current.WallTime.Before(saved.WallTime) {
		return 0, errLeaseWallClockBackward
	}

	return current.WallTime.Sub(saved.WallTime), nil
}

func rebaseLeaseDeadline(
	deadline time.Time,
	saved LeaseClockSnapshot,
	current LeaseClockSnapshot,
	elapsed time.Duration,
) time.Time {
	if deadline.IsZero() {
		return time.Time{}
	}

	return current.WallTime.Add(deadline.Sub(saved.WallTime) - elapsed)
}

func dhcpv4RecoveryIdentity(clientID []byte, hardware net.HardwareAddr) []byte {
	if len(clientID) != 0 {
		return append([]byte{1}, clientID...)
	}

	return append([]byte{2}, hardware...)
}

func dhcpv6RecoveryValue(lease DHCPv6PDLease) dhcpv6RecoveryPayload {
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

func (payload dhcpv6RecoveryPayload) lease() DHCPv6PDLease {
	prefixes := make([]DelegatedPrefix, len(payload.Prefixes))
	for idx, prefix := range payload.Prefixes {
		prefixes[idx] = DelegatedPrefix(prefix)
	}

	addresses := make([]DelegatedAddress, len(payload.Addresses))
	for idx, address := range payload.Addresses {
		addresses[idx] = DelegatedAddress(address)
	}

	return DHCPv6PDLease{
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

// SaveDHCPv4 persists a validated active DHCPv4 lease for connectionID so
// a restarted daemon can verify it through INIT-REBOOT.
//
// It checks interface hardware identity, rejects unassigned or expired
// leases, snapshots boot and wall clocks, and writes an atomic checksummed
// JSON record via LeaseStore.Save.
//
// Example:
//
//	Input:  bound DHCPv4 lease 198.51.100.10/24 for wan-att on enatt0
//	Output: checksummed recovery JSON written atomically under leases dir.
func (store *LeaseRecoveryStore) SaveDHCPv4(
	connectionID string,
	iface string,
	clientID []byte,
	lease LeaseInfo,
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

	if lease.State != LeaseBound && lease.State != LeaseRenewing && lease.State != LeaseRebinding {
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
	for i, route := range lease.Routes {
		routes[i] = dhcpv4RecoveryRoute(route)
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
		ProtocolIdentity: dhcpv4RecoveryIdentity(clientID, link.HardwareAddr),
		Clock:            clock,
		Payload:          payload,
	})
}

// LoadDHCPv4 loads and rebases a saved DHCPv4 assignment for connectionID
// on link during DHCPv4 client startup.
//
// It verifies interface name, hardware address, client identity, and
// monotonic boot/wall clock progression before rebasing lease deadlines.
// Returns [os.ErrNotExist] when no record exists, or an error on mismatch or
// expiry.
//
// Example:
//
//	Input:  wan-att on enatt0 after a 20s daemon restart with 1h remaining
//	Output: rebased LeaseInfo with deadlines shifted forward by 20s.
func (store *LeaseRecoveryStore) LoadDHCPv4(
	connectionID string,
	link *net.Interface,
	clientID []byte,
) (*LeaseInfo, error) {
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
		!bytes.Equal(record.ProtocolIdentity, dhcpv4RecoveryIdentity(clientID, link.HardwareAddr)) {
		return nil, errDHCPv4IdentityMismatch
	}

	var payload dhcpv4RecoveryPayload
	if err := decodeStrictLeaseJSON(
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

	elapsed, err := leaseElapsed(record.Clock, current)
	if err != nil {
		return nil, err
	}

	routes := make([]LeaseRoute, len(payload.Routes))
	for i, route := range payload.Routes {
		routes[i] = LeaseRoute(route)
	}

	lease := &LeaseInfo{
		State:             LeaseBound,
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
		AcquiredAt:        rebaseLeaseDeadline(payload.AcquiredAt, record.Clock, current, elapsed),
		RenewAt:           rebaseLeaseDeadline(payload.RenewAt, record.Clock, current, elapsed),
		RebindAt:          rebaseLeaseDeadline(payload.RebindAt, record.Clock, current, elapsed),
		ExpiresAt:         rebaseLeaseDeadline(payload.ExpiresAt, record.Clock, current, elapsed),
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
// so a restarted daemon can verify prefixes and addresses via Confirm/Rebind.
//
// It verifies link compatibility and unexpired validity before writing an
// atomic checksummed record through LeaseStore.Save.
//
// Example:
//
//	Input:  delegated /56 prefix 2001:db8:100::/56 for wan-att on enatt0
//	Output: checksummed DHCPv6 recovery JSON persisted to disk.
func (store *LeaseRecoveryStore) SaveDHCPv6(connectionID string, lease DHCPv6PDLease) error {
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

	cfg := DHCPv6PDConfig{
		Iface:          lease.LinkName,
		DUID:           lease.DUID,
		IAID:           lease.IAID,
		IANAIAID:       lease.IANAIAID,
		RequestAddress: lease.RequestAddress,
		RequestPrefix:  lease.RequestPrefix,
		Hint:           lease.Hint,
		Clock:          realClock{},
		WaitForRA:      lease.WaitForRA,
		CachedLease:    nil,
		UseDNS:         lease.UseDNS,
	}
	if len(lease.DUID) == 0 || !compatibleDHCPv6Lease(cfg, link, lease) ||
		!latestDHCPv6Validity(lease).After(clock.WallTime) {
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
// on link during DHCPv6PDClient startup.
//
// It verifies link identity, DUID, IAID, and request flags against cfg,
// rebases all lease and prefix/address lifetimes using boot/wall elapsed
// time, and rejects expired or incompatible leases.
//
// Example:
//
//	Input:  wan-att on enatt0 after 15s restart with 30m valid lifetime left
//	Output: rebased DHCPv6PDLease with remaining lifetimes shifted by 15s.
func (store *LeaseRecoveryStore) LoadDHCPv6(
	connectionID string,
	link *net.Interface,
	cfg DHCPv6PDConfig,
) (*DHCPv6PDLease, error) {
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
	if err := decodeStrictLeaseJSON(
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

	elapsed, err := leaseElapsed(record.Clock, current)
	if err != nil {
		return nil, err
	}

	rebaseDHCPv6Lease(&lease, record.Clock, current, elapsed)
	lease.LinkIndex = link.Index
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}

	if !latestDHCPv6Validity(lease).After(current.WallTime) ||
		!compatibleDHCPv6Lease(cfg, link, lease) {
		return nil, errSavedDHCPv6Invalid
	}

	return &lease, nil
}

// Delete removes one saved DHCPv4 or DHCPv6 recovery record for
// connectionID when a lease expires or is withdrawn.
//
// Returns [os.ErrNotExist] if the record does not exist, or an error if the
// store or directory sync fails.
//
// Example:
//
//	Input:  connection wan-att protocol dhcpv4 after lease expiry
//	Output: persisted recovery file removed from disk.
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
// Returns (false, nil) when the record file is absent, and returns an error
// if the file exists but fails checksum or schema validation.
//
// Example:
//
//	Input:  connection wan-att protocol dhcpv6 during startup check
//	Output: true when a valid checksummed recovery record exists on disk.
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
// The store directory must have mode 0700 and contain only MWAN-owned
// records; unknown filenames or corrupt files are retained and joined into
// the returned error.
//
// Example:
//
//	Input:  active connection set {wan-att} after wan-backup is removed
//	Output: wan-backup recovery files deleted while wan-att records remain.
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

	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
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

	sum := sha256.Sum256([]byte(connectionID + "\x00" + string(protocol)))

	return NewLeaseStore(filepath.Join(store.directory, hex.EncodeToString(sum[:])+".json")), nil
}

func dhcpv6RecoveryConfigMatches(
	lease DHCPv6PDLease,
	protocolIdentity []byte,
	cfg DHCPv6PDConfig,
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
	lease *DHCPv6PDLease,
	saved LeaseClockSnapshot,
	current LeaseClockSnapshot,
	elapsed time.Duration,
) {
	lease.AcquiredAt = rebaseLeaseDeadline(lease.AcquiredAt, saved, current, elapsed)
	lease.RenewAt = rebaseLeaseDeadline(lease.RenewAt, saved, current, elapsed)
	lease.RebindAt = rebaseLeaseDeadline(lease.RebindAt, saved, current, elapsed)
	lease.IANARenewAt = rebaseLeaseDeadline(lease.IANARenewAt, saved, current, elapsed)
	lease.IANARebindAt = rebaseLeaseDeadline(lease.IANARebindAt, saved, current, elapsed)

	for idx := range lease.Prefixes {
		lease.Prefixes[idx].PreferredUntil = rebaseLeaseDeadline(
			lease.Prefixes[idx].PreferredUntil,
			saved,
			current,
			elapsed,
		)
		lease.Prefixes[idx].ValidUntil = rebaseLeaseDeadline(
			lease.Prefixes[idx].ValidUntil,
			saved,
			current,
			elapsed,
		)
	}

	for idx := range lease.Addresses {
		lease.Addresses[idx].PreferredUntil = rebaseLeaseDeadline(
			lease.Addresses[idx].PreferredUntil,
			saved,
			current,
			elapsed,
		)
		lease.Addresses[idx].ValidUntil = rebaseLeaseDeadline(
			lease.Addresses[idx].ValidUntil,
			saved,
			current,
			elapsed,
		)
	}
}

func (store *LeaseRecoveryStore) pruneRecord(name string, active map[string]bool) error {
	base := strings.TrimSuffix(name, ".json")
	if !strings.HasSuffix(name, ".json") || len(base) != sha256.Size*2 {
		return errUnknownRecoveryFilename
	}

	encodedHash, err := hex.DecodeString(base)
	if err != nil || hex.EncodeToString(encodedHash) != base {
		return errInvalidRecoveryFilename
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

	data, readErr := io.ReadAll(io.LimitReader(file, maxLeaseRecordSize+1))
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

	if len(data) > maxLeaseRecordSize {
		return errRecoveryExceedsSizeLimit
	}

	var envelope leaseRecordEnvelope
	if err := decodeStrictLeaseJSON(
		data,
		func(decoder *json.Decoder) error { return decoder.Decode(&envelope) },
	); err != nil {
		return err
	}

	if envelope.Version != leaseRecordVersion {
		return errUnsupportedRecoveryVersion
	}

	leaseStore, err := store.leaseStore(envelope.ConnectionID, envelope.Protocol)
	if err != nil {
		return err
	}

	if filepath.Base(leaseStore.path) != name {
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
