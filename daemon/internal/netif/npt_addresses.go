package netif

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
)

const (
	nptEdgeScope   = "npt-edge"
	familyNameIPv6 = "ipv6"
)

var (
	errNPTAddressNotReady = errors.New("NPT address is not ready")
	errLegacyPermanentMAC = errors.New(
		"legacy connection permanent MAC does not match configured name",
	)
	errLegacyDriverMismatch   = errors.New("legacy connection driver does not match")
	errLegacyConfiguredMAC    = errors.New("legacy connection configured MAC does not match")
	errInvalidNPTEdgeRequest  = errors.New("invalid NPT edge request")
	errNPTEdgeIdentityChanged = errors.New("recorded NPT edge identity changed")
	errNPTEdgeBootChanged     = errors.New("NPT edge boot identity changed")
	errNPTEdgeNoOwnership     = errors.New("NPT edge has no exact ownership record")
	errNPTEdgeLinkRenamed     = errors.New("recorded NPT edge link was renamed")
	errNPTEdgeRemainsOnLink   = errors.New("NPT edge remains on link")
)

// NPTEdgeRequest selects one configured provider edge without acquiring
// ordinary addresses.
type NPTEdgeRequest struct {
	ConnectionID connectionid.ID
	Interface    string
	Prefix       netip.Prefix
}

// NPTEdgeRecord records the verified link identity for one scoped provider
// edge.
type NPTEdgeRecord struct {
	ConnectionID   connectionid.ID `json:"connection_id"`
	Interface      string          `json:"interface"`
	InterfaceIndex int             `json:"interface_index"`
	LinkIdentity   string          `json:"link_identity"`
	Prefix         netip.Prefix    `json:"prefix"`
}

// ObservedLink wraps a verified kernel link returned by ObserveLegacyLink.
type ObservedLink struct {
	Link netlink.Link
}

// ObserveLegacyLink looks up connection.Name and verifies its configured
// permanent MAC, driver, and current MAC without modifying kernel settings.
//
// Legacy networkd-owned connections call ObserveLegacyLink before applying
// NPT edge or mapped addresses so an unexpected interface rename or driver
// swap fails loudly.
//
// Example:
//
//	Input:  connection for enatt0 with expected permanent MAC address
//	Output: ObservedLink wrapping the verified link before NPT edge install.
func ObserveLegacyLink(connection interfaceintent.Connection) (ObservedLink, error) {
	link, err := netlink.LinkByName(connection.Name)
	if err != nil {
		if !IsLinkNotFound(err) {
			slog.Warn("Configured link lookup failed", "link", connection.Name, "err", err)
		}

		return ObservedLink{Link: nil}, fmt.Errorf(
			"read configured link %s: %w",
			connection.Name,
			err,
		)
	}

	if connection.Link != nil &&
		(connection.Link.Kind == interfaceintent.KindPhysical || connection.Link.Kind == "") &&
		connection.Link.Match.HardwareAddress != "" {
		matched, err := physicalLink(connection)
		if err != nil {
			return ObservedLink{Link: nil}, err
		}

		if matched.link == nil || matched.link.Attrs().Index != link.Attrs().Index ||
			matched.link.Attrs().Name != connection.Name {
			slog.Warn(
				"legacy connection permanent MAC mismatch",
				"connection",
				connection.ID,
				"name",
				connection.Name,
				"err",
				errLegacyPermanentMAC,
			)

			return ObservedLink{Link: nil}, fmt.Errorf(
				"%w: connection %s name %s",
				errLegacyPermanentMAC,
				connection.ID,
				connection.Name,
			)
		}
	}

	if connection.Link != nil && connection.Link.Match.Driver != "" {
		driver := link.Type()
		if driver != "veth" {
			path, err := filepath.EvalSymlinks(
				filepath.Join("/sys/class/net", connection.Name, "device/driver"),
			)
			if err != nil {
				slog.Warn("resolve legacy link driver failed", "link", connection.Name, "err", err)

				return ObservedLink{Link: nil}, fmt.Errorf(
					"resolve driver for %s: %w",
					connection.Name,
					err,
				)
			}

			driver = filepath.Base(path)
		}

		if driver != connection.Link.Match.Driver {
			slog.Warn(
				"legacy connection driver mismatch",
				"connection",
				connection.ID,
				"err",
				errLegacyDriverMismatch,
			)

			return ObservedLink{Link: nil}, fmt.Errorf(
				"%w: %s",
				errLegacyDriverMismatch,
				connection.ID,
			)
		}
	}

	if connection.Link != nil && connection.Link.HardwareAddress != "" &&
		!strings.EqualFold(link.Attrs().HardwareAddr.String(), connection.Link.HardwareAddress) {
		slog.Warn(
			"legacy connection configured MAC mismatch",
			"connection",
			connection.ID,
			"err",
			errLegacyConfiguredMAC,
		)

		return ObservedLink{Link: nil}, fmt.Errorf("%w: %s", errLegacyConfiguredMAC, connection.ID)
	}

	return ObservedLink{Link: link}, nil
}

func nptEdgeObject(record NPTEdgeRecord) ownedStaticObject {
	return ownedStaticObject{
		Scope:        nptEdgeScope,
		ConnectionID: record.ConnectionID.String(),
		Family:       familyNameIPv6,
		LinkName:     record.Interface,
		LinkIndex:    record.InterfaceIndex,
		LinkIdentity: record.LinkIdentity,
		Prefix:       record.Prefix.String(),
		Destination:  "",
		Gateway:      "",
		Metric:       0,
	}
}

// EnsureNPTEdge reserves scoped ownership for a /128 IPv6 NPT edge address
// on link, installs it, and verifies that duplicate address detection passes.
//
// If an ordinary owned address on the same link already uses the target IPv6
// address, EnsureNPTEdge verifies DAD on that address without writing a
// duplicate scoped record. Failures are logged and returned wrapped.
//
// Example:
//
//	Input:  2001:db8:1::1/128 on enatt0 for an active NPTv6 policy
//	Output: receipt journaled on disk and /128 address installed on enatt0.
func (r *OwnedStaticReconciler) EnsureNPTEdge(
	request NPTEdgeRequest,
	link netlink.Link,
) (NPTEdgeRecord, error) {
	record, err := r.ensureNPTEdge(request, link)
	if err != nil {
		slog.Warn("NPT edge installation failed", "connection", request.ConnectionID, "err", err)
	}

	return record, err
}

func (r *OwnedStaticReconciler) ensureNPTEdge(
	request NPTEdgeRequest,
	link netlink.Link,
) (NPTEdgeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record := NPTEdgeRecord{
		ConnectionID:   request.ConnectionID,
		Interface:      request.Interface,
		InterfaceIndex: link.Attrs().Index,
		LinkIdentity:   LinkOwnershipIdentity(link),
		Prefix:         request.Prefix,
	}
	if !request.Prefix.IsValid() || !request.Prefix.Addr().Is6() ||
		request.Prefix.Bits() != ipv6AddressBits ||
		!request.Prefix.Addr().IsGlobalUnicast() ||
		request.Interface != link.Attrs().Name {
		slog.Warn(
			"invalid NPT edge address request",
			"connection_id",
			request.ConnectionID,
			"err",
			errInvalidNPTEdgeRequest,
		)

		return NPTEdgeRecord{}, fmt.Errorf("%w: %s", errInvalidNPTEdgeRequest, request.ConnectionID)
	}

	value := nptEdgeObject(record)

	for _, old := range r.journal.Objects {
		if staticObjectKey(old) == staticObjectKey(value) && old != value {
			slog.Warn(
				"NPT edge link identity changed",
				"connection_id",
				request.ConnectionID,
				"err",
				errNPTEdgeIdentityChanged,
			)

			return NPTEdgeRecord{}, fmt.Errorf(
				"%w: %s",
				errNPTEdgeIdentityChanged,
				request.ConnectionID,
			)
		}
	}

	if ordinary, found := r.ordinaryNPTAddress(value); found {
		return NPTEdgeRecord{}, VerifyNPTLocalAddress(link, ordinary)
	}

	if err := r.ensureAddress(
		link,
		nptEdgeObject(record),
		OwnedAddressLifetime{PreferredUntil: time.Time{}, ValidUntil: time.Time{}},
	); err != nil {
		return NPTEdgeRecord{}, err
	}

	if err := VerifyNPTLocalAddress(link, request.Prefix); err != nil {
		return NPTEdgeRecord{}, err
	}

	return record, nil
}

// VerifyNPTLocalAddress checks that prefix is assigned on link without
// tentative or DAD-failed flags before NPTv6 traffic uses it.
//
// Returns nil when the address is ready, or errNPTAddressNotReady when the
// address is missing or still tentative.
//
// Example:
//
//	Input:  newly installed 2001:db8:1::1/128 on enatt0
//	Output: nil once kernel clears IFA_F_TENTATIVE, or error if DAD fails.
func VerifyNPTLocalAddress(link netlink.Link, prefix netip.Prefix) error {
	addresses, err := netlink.AddrList(link, unix.AF_INET6)
	if err != nil {
		slog.Warn("verify NPT address", "prefix", prefix, "err", err)

		return fmt.Errorf("read NPT address %s: %w", prefix, err)
	}

	for _, address := range addresses {
		if addressMatches(address, prefix) &&
			address.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0 {
			return nil
		}
	}

	return fmt.Errorf("%w: %s on %s", errNPTAddressNotReady, prefix, link.Attrs().Name)
}

func (r *OwnedStaticReconciler) ordinaryNPTAddress(value ownedStaticObject) (netip.Prefix, bool) {
	want, _ := netip.ParsePrefix(value.Prefix)

	for _, owned := range r.journal.Objects {
		if owned.Scope != "" || owned.ConnectionID != value.ConnectionID ||
			owned.LinkName != value.LinkName || owned.LinkIndex != value.LinkIndex ||
			owned.LinkIdentity != value.LinkIdentity {
			continue
		}

		prefix, err := netip.ParsePrefix(owned.Prefix)
		if err == nil && prefix.Addr() == want.Addr() {
			return prefix, true
		}
	}

	return netip.Prefix{}, false
}

// RecordedNPTEdges returns all scoped NPT edge receipts currently stored in
// the static ownership journal, excluding ordinary address records.
//
// Callers compare the returned list against active NPTv6 policies to find
// stale edge addresses that should be released.
//
// Example:
//
//	Input:  NPTv6 policy removed from enatt0 during network.json reload
//	Output: slice containing the recorded 2001:db8:1::1/128 NPTEdgeRecord.
func (r *OwnedStaticReconciler) RecordedNPTEdges() []NPTEdgeRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	var records []NPTEdgeRecord

	for _, value := range r.journal.Objects {
		if value.Scope != nptEdgeScope {
			continue
		}

		connID := connectionid.ID(value.ConnectionID)
		prefix, err := netip.ParsePrefix(value.Prefix)
		if err != nil {
			continue
		}

		records = append(
			records,
			NPTEdgeRecord{
				ConnectionID:   connID,
				Interface:      value.LinkName,
				InterfaceIndex: value.LinkIndex,
				LinkIdentity:   value.LinkIdentity,
				Prefix:         prefix,
			},
		)
	}

	return records
}

// ReleaseNPTEdge verifies the current boot ID and exact journal receipt
// before removing an owned NPT edge address from the kernel.
//
// If the link disappeared or changed identity, ReleaseNPTEdge forgets the
// stale receipt without touching other links. If the link was renamed or
// the address remains after deletion, it returns a wrapped static error.
//
// Example:
//
//	Input:  NPTEdgeRecord for 2001:db8:1::1/128 on enatt0
//	Output: /128 removed from kernel and receipt deleted from journal.
func (r *OwnedStaticReconciler) ReleaseNPTEdge(record NPTEdgeRecord) error {
	err := r.releaseNPTEdge(record)
	if err != nil {
		slog.Warn("NPT edge release failed", "connection", record.ConnectionID, "err", err)
	}

	return err
}

func (r *OwnedStaticReconciler) releaseNPTEdge(record NPTEdgeRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	value := nptEdgeObject(record)
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		slog.Warn("NPT edge boot identity read failed", "err", err)

		return fmt.Errorf("verify NPT edge boot identity: %w", err)
	}

	if string(bootID) != r.journal.BootID {
		return errNPTEdgeBootChanged
	}

	if !slices.Contains(r.journal.Objects, value) {
		slog.Warn(
			"NPT edge ownership record missing",
			"prefix",
			record.Prefix,
			"err",
			errNPTEdgeNoOwnership,
		)

		return fmt.Errorf("%w: %s", errNPTEdgeNoOwnership, record.Prefix)
	}

	link, err := netlink.LinkByIndex(record.InterfaceIndex)
	if IsLinkNotFound(err) {
		return r.forget(value)
	}

	if err != nil {
		slog.Warn(
			"recorded NPT edge link lookup failed",
			"index",
			record.InterfaceIndex,
			"err",
			err,
		)

		return fmt.Errorf("read recorded NPT edge link: %w", err)
	}

	if !LinkMatchesIdentity(link, record.InterfaceIndex, record.LinkIdentity) {
		return r.forget(value)
	}

	if link.Attrs().Name != record.Interface {
		slog.Warn(
			"NPT edge link renamed",
			"expected",
			record.Interface,
			"actual",
			link.Attrs().Name,
			"err",
			errNPTEdgeLinkRenamed,
		)

		return fmt.Errorf(
			"%w: %s renamed to %s",
			errNPTEdgeLinkRenamed,
			record.Interface,
			link.Attrs().Name,
		)
	}

	if err := removeStaticAddress(link, value); err != nil {
		return err
	}

	addresses, err := netlink.AddrList(link, unix.AF_INET6)
	if err != nil {
		slog.Warn("NPT edge deletion verification failed", "iface", record.Interface, "err", err)

		return fmt.Errorf("verify NPT edge deletion: %w", err)
	}

	for _, address := range addresses {
		if addressMatches(address, record.Prefix) {
			slog.Warn(
				"NPT edge address remains on link",
				"iface",
				record.Interface,
				"prefix",
				record.Prefix,
				"err",
				errNPTEdgeRemainsOnLink,
			)

			return fmt.Errorf(
				"%w: %s on %s",
				errNPTEdgeRemainsOnLink,
				record.Prefix,
				record.Interface,
			)
		}
	}

	return r.forget(value)
}
