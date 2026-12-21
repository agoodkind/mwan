package netif

// Link reconciliation applies the current WANCONFIG and records the virtual
// links it creates. After a restart, the journal lets the reconciler verify
// link ownership before reusing a link or deleting it when config omits it.
//
//	configured VLAN 397 -> create VLAN and record its identity
//	removed VLAN 397    -> verify its identity and keep it while local children depend on it

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/interfaceintent"
)

var applyHardwareAddress = applyLinkHardwareAddress

const (
	ownedAliasPrefix = "mwan-link:"
	ownedOpConfigure = "configure"
)

// OwnedLinkStatus reports the kernel reconciliation state of one connection.
type OwnedLinkStatus string

const (
	// OwnedLinkReady means the configured link exists with applied settings.
	OwnedLinkReady OwnedLinkStatus = "ready"
	// OwnedLinkWaiting means a required kernel link is absent.
	OwnedLinkWaiting OwnedLinkStatus = "waiting"
	// OwnedLinkPendingRename means a physical link needs a boot-time rename.
	OwnedLinkPendingRename OwnedLinkStatus = "pending-rename"
	// OwnedLinkFailed means the requested operation failed.
	OwnedLinkFailed OwnedLinkStatus = "failed"
	// OwnedLinkRemoved means a stale owned virtual link was deleted.
	OwnedLinkRemoved OwnedLinkStatus = "removed"
)

// OwnedLinkResult records one connection's observed kernel operation.
type OwnedLinkResult struct {
	ConnectionID string
	Name         string
	ActualName   string
	IfIndex      int
	Status       OwnedLinkStatus
	Dependency   string
	Operation    string
	Err          error
}

func newOwnedLinkResult(id string, name string, status OwnedLinkStatus) OwnedLinkResult {
	return OwnedLinkResult{
		ConnectionID: id,
		Name:         name,
		ActualName:   "",
		IfIndex:      0,
		Status:       status,
		Dependency:   "",
		Operation:    "",
		Err:          nil,
	}
}

type virtualRecord struct {
	BootID         string                 `json:"boot_id"`
	ConnectionID   string                 `json:"connection_id"`
	Alias          string                 `json:"alias"`
	TempName       string                 `json:"temp_name"`
	Name           string                 `json:"name"`
	Kind           string                 `json:"kind"`
	VLANID         uint16                 `json:"vlan_id,omitempty"`
	Parent         string                 `json:"parent,omitempty"`
	ParentMAC      string                 `json:"parent_mac,omitempty"`
	ParentBoot     string                 `json:"parent_boot,omitempty"`
	ParentKind     string                 `json:"parent_kind,omitempty"`
	ParentName     string                 `json:"parent_name,omitempty"`
	ParentIndex    int                    `json:"parent_index,omitempty"`
	LinkIndex      int                    `json:"link_index,omitempty"`
	Complete       bool                   `json:"complete"`
	Quarantined    bool                   `json:"quarantined,omitempty"`
	TunnelProtocol string                 `json:"tunnel_protocol,omitempty"`
	TunnelRemote   string                 `json:"tunnel_remote,omitempty"`
	TunnelLocal    string                 `json:"tunnel_local,omitempty"`
	TunnelTTL      uint8                  `json:"tunnel_ttl,omitempty"`
	VXLAN          *interfaceintent.VXLAN `json:"vxlan,omitempty"`
}

type membershipRecord struct {
	SlaveAlias  string `json:"slave_alias,omitempty"`
	SlaveMAC    string `json:"slave_mac,omitempty"`
	MasterAlias string `json:"master_alias,omitempty"`
	MasterName  string `json:"master_name"`
	MasterBoot  string `json:"master_boot"`
	MasterIndex int    `json:"master_index"`
}

var (
	errOwnedLinkStatePathEmpty   = errors.New("owned link state path is empty")
	errLinkDependencyCycle       = errors.New("link dependency cycle")
	errConnectionMissingLink     = errors.New("connection has no link intent")
	errInvalidVLANIntent         = errors.New("connection has invalid VLAN intent")
	errVLANParentNotPresent      = errors.New("VLAN parent is not present")
	errBridgeMasterNotPresent    = errors.New("bridge master is not present")
	errLinkNotABridge            = errors.New("link is not a bridge")
	errPhysicalLacksPermanentMAC = errors.New("physical connection lacks a permanent MAC match")
	errPhysicalMatchesMultiLinks = errors.New("physical connection matches multiple links")
	errBridgeMembershipOutside   = errors.New(
		"link has a bridge membership outside its ownership record",
	)
	errBridgeMembershipUnrecorded = errors.New("link has an unrecorded bridge membership")
	errMissingMembershipIdentity  = errors.New("link lacks a stable membership identity")
	errMembershipMatchesMulti     = errors.New("membership matches multiple slaves")
	errBridgeMembershipChanged    = errors.New(
		"bridge membership no longer matches its ownership record",
	)
)

type ownedLinkState struct {
	Virtuals    map[string]virtualRecord    `json:"virtuals"`
	Memberships map[string]membershipRecord `json:"memberships"`
}

// OwnedLinkReconciler serializes link mutations and persists their
// ownership records.
type OwnedLinkReconciler struct {
	mu        sync.Mutex
	statePath string
	bootID    string
	state     ownedLinkState
}

// NewOwnedLinkReconciler opens or initializes the durable owned-link journal
// at statePath during daemon startup.
//
// It records the host boot ID so previous-boot virtual links and bridge
// memberships are distinguished from live links, returning an error if
// statePath is empty or the journal cannot be decoded.
//
// Example:
//
//	Input:  /var/lib/mwan/links.json after daemon restart
//	Output: reconciler loaded with existing receipts for enatt0.100 and br-lan.
func NewOwnedLinkReconciler(statePath string) (*OwnedLinkReconciler, error) {
	if statePath == "" {
		return nil, errOwnedLinkStatePathEmpty
	}

	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		slog.Warn("owned link boot ID read failed", "err", err)

		return nil, fmt.Errorf("read boot ID: %w", err)
	}

	reconciler := &OwnedLinkReconciler{
		mu:        sync.Mutex{},
		statePath: statePath,
		bootID:    strings.TrimSpace(string(bootID)),
		state: ownedLinkState{
			Virtuals:    make(map[string]virtualRecord),
			Memberships: make(map[string]membershipRecord),
		},
	}
	if _, err := readOwnedJournal(statePath, &reconciler.state); err != nil {
		slog.Warn("owned link state read failed", "path", statePath, "err", err)

		return nil, fmt.Errorf("read owned link state: %w", err)
	}

	if reconciler.state.Virtuals == nil {
		reconciler.state.Virtuals = make(map[string]virtualRecord)
	}

	if reconciler.state.Memberships == nil {
		reconciler.state.Memberships = make(map[string]membershipRecord)
	}

	return reconciler, nil
}

// Reconcile converges all MWAN-owned links in connections and prunes removed
// virtual links and bridge memberships.
//
// Each connection is resolved in dependency order (parents and bridge
// masters first) and reported individually in the returned slice. A nil
// prepare raises links without pre-up sysctl preparation.
//
// Example:
//
//	Input:  desired VLAN enatt0.100 on parent enatt0
//	Output: 802.1Q link created, accept_ra prepared, and link brought up.
func (r *OwnedLinkReconciler) Reconcile(
	ctx context.Context,
	log *slog.Logger,
	connections []interfaceintent.Connection,
	prepare OwnedLinkPreparer,
) ([]OwnedLinkResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if log == nil {
		log = slog.Default()
	}

	pass := &ownedLinkPass{
		log:      log,
		prepare:  prepare,
		byName:   make(map[string]interfaceintent.Connection, len(connections)),
		resolved: make(map[string]OwnedLinkResult),
		visiting: make(map[string]bool),
	}
	owned := make(map[string]interfaceintent.Connection)

	for _, connection := range connections {
		pass.byName[connection.Name] = connection
		if connection.Owner == interfaceintent.OwnerMWAN {
			owned[connection.ID.String()] = connection
		}
	}

	var results []OwnedLinkResult

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		result := r.reconcileOne(ctx, connection, pass)
		if result.Err != nil {
			log.WarnContext(
				ctx,
				"owned link failed",
				"connection",
				result.ConnectionID,
				"operation",
				result.Operation,
				"err",
				result.Err,
			)
		}

		results = append(results, result)
	}

	removed, err := r.prune(ctx, owned)
	results = append(results, removed...)

	return results, err
}

func (r *OwnedLinkReconciler) matchesRecordedMaster(
	master netlink.Link,
	record membershipRecord,
) bool {
	if record.MasterAlias != "" {
		return record.MasterBoot == r.bootID && master.Attrs().Index == record.MasterIndex &&
			master.Attrs().Alias == record.MasterAlias
	}

	return record.MasterBoot == r.bootID && master.Attrs().Index == record.MasterIndex &&
		master.Attrs().Alias == "" && master.Attrs().Name == record.MasterName
}

func matchesRecordedSlave(slave netlink.Link, record membershipRecord) bool {
	if record.SlaveAlias != "" {
		return slave.Attrs().Alias == record.SlaveAlias
	}

	return record.SlaveMAC != "" && linkMAC(slave) == record.SlaveMAC
}

// save writes the journal and syncs its directory.
func (r *OwnedLinkReconciler) save() error {
	const state = "owned link state"
	if err := writeOwnedJournal(r.statePath, state, r.state); err != nil {
		return err
	}

	return syncOwnedDirectory(r.statePath, state, state)
}

func aliasFor(connID string) string { return ownedAliasPrefix + connID }

func isAliasForConnection(alias string, connID string) bool {
	base := aliasFor(connID)

	return alias == base || strings.HasPrefix(alias, base+":")
}

func isOtherOwnedAlias(alias string, connID string) bool {
	if !strings.HasPrefix(alias, ownedAliasPrefix) {
		return false
	}

	if connID == "" {
		return true
	}

	return !isAliasForConnection(alias, connID)
}

type ownedLinkPass struct {
	log      *slog.Logger
	prepare  OwnedLinkPreparer
	byName   map[string]interfaceintent.Connection
	resolved map[string]OwnedLinkResult
	visiting map[string]bool
}

func (r *OwnedLinkReconciler) reconcileOne(
	ctx context.Context,
	connection interfaceintent.Connection,
	pass *ownedLinkPass,
) OwnedLinkResult {
	connID := connection.ID.String()
	resolved := pass.resolved
	if result, ok := resolved[connID]; ok {
		return result
	}

	result := newOwnedLinkResult(connID, connection.Name, OwnedLinkWaiting)
	if err := ctx.Err(); err != nil {
		result.Status, result.Err = OwnedLinkFailed, err

		return result
	}

	if pass.visiting[connID] {
		result.Status = OwnedLinkFailed
		result.Err = fmt.Errorf("%w: %s", errLinkDependencyCycle, connID)

		return result
	}

	pass.visiting[connID] = true
	defer delete(pass.visiting, connID)
	if connection.Link == nil {
		result.Status = OwnedLinkFailed
		result.Err = fmt.Errorf("%w: %s", errConnectionMissingLink, connID)
		resolved[connID] = result

		return result
	}

	parent, underlay, present := r.requiredLinks(ctx, connection, pass, &result)
	if !present {
		resolved[connID] = result

		return result
	}

	var link netlink.Link

	created, err := r.resolveOwnedLink(connection, parent.link, underlay.link, &link)
	if err != nil {
		result.Status, result.Err, result.Operation = OwnedLinkFailed, err, "resolve"
		if errors.Is(err, errTunnelEndpointsHeld) {
			result.Status, result.Operation = OwnedLinkWaiting, "wait-for-tunnel"
		}

		resolved[connID] = result

		return result
	}

	if link == nil {
		result.Operation = "wait-for-link"
		resolved[connID] = result

		return result
	}

	result.ActualName, result.IfIndex = link.Attrs().Name, link.Attrs().Index
	if created {
		result.Operation = "create"
	} else {
		result.Operation = "reconcile"
	}

	if !r.reconcileLinkMAC(connID, &link, connection.Link.HardwareAddress, &result) {
		resolved[connID] = result

		return result
	}

	if !r.reconcileMembership(ctx, connection, link, pass, &result) {
		resolved[connID] = result

		return result
	}

	if err := applyLinkSettings(ctx, pass, link, connection, result); err != nil {
		result.Status, result.Err, result.Operation = OwnedLinkFailed, err, ownedOpConfigure
		resolved[connID] = result

		return result
	}

	result.Status = OwnedLinkReady
	if result.ActualName != result.Name {
		result.Status = OwnedLinkPendingRename
	}

	resolved[connID] = result

	return result
}

func (r *OwnedLinkReconciler) resolveOwnedLink(
	connection interfaceintent.Connection,
	parent netlink.Link,
	underlay netlink.Link,
	out *netlink.Link,
) (bool, error) {
	switch connection.Link.Kind {
	case interfaceintent.KindPhysical, "":
		resolved, err := physicalLink(connection)
		*out = resolved.link

		return false, err
	case interfaceintent.KindNamed:
		err := resolveNamedLink(connection, out)

		return false, err
	case interfaceintent.KindVLAN, interfaceintent.KindBridge, interfaceintent.KindTunnel:
		resolved, created, err := r.convergedVirtualLink(connection, parent, underlay)
		*out = resolved.link

		return created, err
	default:
		resolved, created, err := r.convergedVirtualLink(connection, parent, underlay)
		*out = resolved.link

		return created, err
	}
}

func desiredLinkMAC(link netlink.Link, configured net.HardwareAddr) string {
	if perm := link.Attrs().PermHWAddr; len(perm) != 0 {
		return strings.ToLower(perm.String())
	}

	return strings.ToLower(configured.String())
}

func (r *OwnedLinkReconciler) writeAheadSlaveMAC(
	connectionID string,
	link netlink.Link,
	address net.HardwareAddr,
) (membershipRecord, bool, error) {
	record, recorded := r.state.Memberships[connectionID]
	if !recorded || record.SlaveAlias != "" {
		return record, false, nil
	}

	nextMAC := desiredLinkMAC(link, address)
	if record.SlaveMAC == nextMAC {
		return record, false, nil
	}

	previous := record
	record.SlaveMAC = nextMAC
	r.state.Memberships[connectionID] = record
	if err := r.save(); err != nil {
		r.state.Memberships[connectionID] = previous

		return previous, false, err
	}

	return previous, true, nil
}

func (r *OwnedLinkReconciler) reconcileLinkMAC(
	connectionID string,
	link *netlink.Link,
	configured string,
	result *OwnedLinkResult,
) bool {
	if configured == "" {
		return true
	}

	current := *link
	address, err := net.ParseMAC(configured)
	if err != nil {
		slog.Warn("configured link MAC is invalid", "link", current.Attrs().Name, "err", err)
		parseErr := fmt.Errorf("parse configured MAC: %w", err)
		result.Status, result.Err, result.Operation = OwnedLinkFailed, parseErr, ownedOpConfigure

		return false
	}

	if strings.EqualFold(current.Attrs().HardwareAddr.String(), address.String()) {
		return true
	}

	previous, updatedRecord, err := r.writeAheadSlaveMAC(connectionID, current, address)
	if err != nil {
		result.Status, result.Err, result.Operation = OwnedLinkFailed, err, ownedOpConfigure

		return false
	}

	macChanged, err := applyHardwareAddress(link, configured)
	if err != nil {
		if updatedRecord && !macChanged {
			r.state.Memberships[connectionID] = previous
			if rollbackErr := r.save(); rollbackErr != nil {
				err = errors.Join(err, rollbackErr)
			}
		}

		result.Status, result.Err, result.Operation = OwnedLinkFailed, err, ownedOpConfigure

		return false
	}

	return true
}

func (r *OwnedLinkReconciler) vlanParent(
	ctx context.Context,
	connection interfaceintent.Connection,
	pass *ownedLinkPass,
	result *OwnedLinkResult,
) resolvedLink {
	if connection.Link.VLAN == nil || connection.Link.VLAN.ID == 0 ||
		connection.Link.VLAN.ID > 4094 {
		result.Status = OwnedLinkFailed
		result.Err = fmt.Errorf("%w: %s", errInvalidVLANIntent, connection.ID)

		return resolvedLink{link: nil}
	}

	result.Dependency = connection.Link.VLAN.Parent
	parent, dependency := r.dependency(ctx, result.Dependency, pass)
	if parent.link != nil {
		return parent
	}

	result.Operation = "wait-for-parent"
	result.Err = fmt.Errorf("%w: %s", errVLANParentNotPresent, result.Dependency)
	if dependency.Err != nil {
		result.Err = dependency.Err
	}

	if dependency.Status == OwnedLinkFailed {
		result.Status, result.Operation = OwnedLinkFailed, "resolve-parent"
	}

	return resolvedLink{link: nil}
}

func (r *OwnedLinkReconciler) reconcileMembership(
	ctx context.Context,
	connection interfaceintent.Connection,
	link netlink.Link,
	pass *ownedLinkPass,
	result *OwnedLinkResult,
) bool {
	if connection.Link.BridgeMaster == "" {
		if err := r.detach(connection.ID.String()); err != nil {
			result.Status, result.Err, result.Operation = OwnedLinkFailed, err, "detach-bridge"

			return false
		}

		return true
	}

	result.Dependency = connection.Link.BridgeMaster
	master, dependency := r.dependency(ctx, result.Dependency, pass)
	if master.link == nil {
		result.Operation = "wait-for-bridge"
		result.Err = fmt.Errorf("%w: %s", errBridgeMasterNotPresent, result.Dependency)
		if dependency.Err != nil {
			result.Err = dependency.Err
		}

		if dependency.Status == OwnedLinkFailed {
			result.Status, result.Operation = OwnedLinkFailed, "resolve-bridge"
		}

		return false
	}

	if master.link.Type() != virtualBridgeKind {
		result.Status = OwnedLinkFailed
		result.Err = fmt.Errorf("%w: %s", errLinkNotABridge, result.Dependency)

		return false
	}

	if err := r.attach(connection.ID.String(), link, master.link); err != nil {
		result.Status, result.Err, result.Operation = OwnedLinkFailed, err, "attach-bridge"

		return false
	}

	return true
}

func (r *OwnedLinkReconciler) dependency(
	ctx context.Context,
	name string,
	pass *ownedLinkPass,
) (resolvedLink, OwnedLinkResult) {
	connection, ok := pass.byName[name]
	if !ok {
		result := newOwnedLinkResult("", name, OwnedLinkWaiting)
		result.Dependency = name

		return resolvedLink{link: nil}, result
	}

	if connection.Owner == interfaceintent.OwnerMWAN {
		result := r.reconcileOne(ctx, connection, pass)
		if result.Status != OwnedLinkReady && result.Status != OwnedLinkPendingRename {
			return resolvedLink{link: nil}, result
		}

		link, err := netlink.LinkByIndex(result.IfIndex)
		if err != nil {
			missing := newOwnedLinkResult("", name, OwnedLinkWaiting)
			missing.Err = err

			return resolvedLink{link: nil}, missing
		}

		return resolvedLink{link: link}, result
	}

	if connection.Link != nil &&
		(connection.Link.Kind == interfaceintent.KindPhysical || connection.Link.Kind == "") {
		link, err := resolveConnectionLink(slog.Default(), connection)
		if err != nil {
			failed := newOwnedLinkResult("", name, OwnedLinkFailed)
			failed.Err = err

			return resolvedLink{link: nil}, failed
		}

		return link, newOwnedLinkResult("", name, OwnedLinkReady)
	}

	link, err := netlink.LinkByName(connection.Name)
	if IsLinkNotFound(err) {
		return resolvedLink{link: nil}, newOwnedLinkResult("", name, OwnedLinkWaiting)
	}

	if err != nil {
		failed := newOwnedLinkResult("", name, OwnedLinkFailed)
		failed.Err = err

		return resolvedLink{link: nil}, failed
	}

	if connection.Link != nil && connection.Link.Kind == interfaceintent.KindBridge &&
		link.Type() != virtualBridgeKind {
		failed := newOwnedLinkResult("", name, OwnedLinkFailed)
		failed.Err = fmt.Errorf("%w: %s", errLinkNotABridge, connection.Name)

		return resolvedLink{link: nil}, failed
	}

	return resolvedLink{link: link}, newOwnedLinkResult("", name, OwnedLinkReady)
}

func physicalLink(connection interfaceintent.Connection) (resolvedLink, error) {
	match := connection.Link.Match
	if match.HardwareAddress == "" {
		slog.Warn(
			"physical connection lacks permanent MAC",
			"connection",
			connection.ID,
			"err",
			errPhysicalLacksPermanentMAC,
		)

		return resolvedLink{
			link: nil,
		}, fmt.Errorf("%w: %s", errPhysicalLacksPermanentMAC, connection.ID)
	}

	links, err := netlink.LinkList()
	if err != nil {
		slog.Warn(
			"physical link listing failed",
			"connection_id",
			connection.ID.String(),
			"err",
			err,
		)

		return resolvedLink{link: nil}, fmt.Errorf("list physical links: %w", err)
	}

	var found netlink.Link

	for _, link := range links {
		if link.Type() == virtualBridgeKind || link.Type() == linkTypeVLAN ||
			len(link.Attrs().PermHWAddr) == 0 ||
			!strings.EqualFold(link.Attrs().PermHWAddr.String(), match.HardwareAddress) {
			continue
		}

		if found != nil {
			slog.Warn(
				"physical connection matches multiple links",
				"connection",
				connection.ID,
				"err",
				errPhysicalMatchesMultiLinks,
			)

			return resolvedLink{
				link: nil,
			}, fmt.Errorf("%w: %s", errPhysicalMatchesMultiLinks, connection.ID)
		}

		found = link
	}

	return resolvedLink{link: found}, nil
}

var errNamedLinkAlias = errors.New("named link has owned alias for another connection")

func resolveNamedLink(connection interfaceintent.Connection, out *netlink.Link) error {
	link, err := netlink.LinkByName(connection.Name)
	if IsLinkNotFound(err) {
		*out = nil

		return nil
	}

	if err != nil {
		slog.Warn(
			"named link lookup failed",
			"connection_id",
			connection.ID.String(),
			"link",
			connection.Name,
			"err",
			err,
		)

		return fmt.Errorf("lookup named link %s: %w", connection.Name, err)
	}

	attrs := link.Attrs()
	if attrs != nil && isOtherOwnedAlias(attrs.Alias, connection.ID.String()) {
		slog.Warn(
			"named link has alias for another connection",
			"connection_id",
			connection.ID.String(),
			"link",
			connection.Name,
			"alias",
			attrs.Alias,
		)

		return fmt.Errorf("%w: %s (%q)", errNamedLinkAlias, connection.Name, attrs.Alias)
	}

	*out = link

	return nil
}

func linkMAC(link netlink.Link) string {
	address := link.Attrs().PermHWAddr
	if len(address) == 0 {
		address = link.Attrs().HardwareAddr
	}

	return strings.ToLower(address.String())
}

func parentRecord(link netlink.Link) (string, string) {
	return link.Attrs().Alias, linkMAC(link)
}

func (r *OwnedLinkReconciler) matchesParentRecord(record virtualRecord, parent netlink.Link) bool {
	if record.ParentIndex != parent.Attrs().Index {
		return false
	}

	if record.ParentKind == virtualBridgeKind {
		if record.ParentBoot != r.bootID || parent.Type() != virtualBridgeKind ||
			parent.Attrs().Alias != record.Parent {
			return false
		}

		return record.Parent != "" || parent.Attrs().Name == record.ParentName
	}

	alias, mac := parentRecord(parent)
	if record.Parent != "" {
		return alias == record.Parent
	}

	return record.ParentMAC != "" && mac == record.ParentMAC
}

func (r *OwnedLinkReconciler) matchesRecordedVirtual(link netlink.Link, record virtualRecord) bool {
	if !record.Complete || record.Alias == "" || link.Attrs().Alias != record.Alias ||
		record.BootID != r.bootID || record.LinkIndex == 0 ||
		link.Attrs().Index != record.LinkIndex || link.Type() != record.kernelType() {
		return false
	}

	if record.Kind == string(interfaceintent.KindBridge) ||
		record.Kind == string(interfaceintent.KindTunnel) {
		if record.TunnelProtocol == string(interfaceintent.TunnelProtocolVXLAN) {
			return matchesVXLANRecord(link, record) && r.matchesVXLANUnderlay(record)
		}

		return true
	}

	if record.Kind != string(interfaceintent.KindVLAN) || link.Attrs().ParentIndex == 0 {
		return false
	}

	vlan, ok := link.(*netlink.Vlan)
	if !ok || vlan.VlanId != int(record.VLANID) ||
		vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		return false
	}

	parent, err := netlink.LinkByIndex(link.Attrs().ParentIndex)
	if err != nil {
		return false
	}

	return r.matchesParentRecord(record, parent)
}

func (r *OwnedLinkReconciler) attach(connID string, slave netlink.Link, master netlink.Link) error {
	if slave.Attrs().MasterIndex == master.Attrs().Index {
		record, recorded := r.state.Memberships[connID]
		if !recorded || !matchesRecordedSlave(slave, record) ||
			!r.matchesRecordedMaster(master, record) {
			slog.Warn(
				"bridge membership outside ownership record",
				"link",
				slave.Attrs().Name,
				"err",
				errBridgeMembershipOutside,
			)

			return fmt.Errorf("%w: %s", errBridgeMembershipOutside, slave.Attrs().Name)
		}

		return nil
	}

	if err := r.detachPriorBridgeMaster(connID, slave); err != nil {
		return err
	}

	record := membershipRecord{
		SlaveAlias:  "",
		SlaveMAC:    "",
		MasterAlias: master.Attrs().Alias,
		MasterName:  master.Attrs().Name,
		MasterBoot:  r.bootID,
		MasterIndex: master.Attrs().Index,
	}
	if strings.HasPrefix(slave.Attrs().Alias, ownedAliasPrefix) {
		record.SlaveAlias = slave.Attrs().Alias
	} else {
		record.SlaveMAC = linkMAC(slave)
	}

	if record.SlaveAlias == "" && record.SlaveMAC == "" {
		slog.Warn(
			"link lacks stable membership identity",
			"link",
			slave.Attrs().Name,
			"err",
			errMissingMembershipIdentity,
		)

		return fmt.Errorf("%w: %s", errMissingMembershipIdentity, slave.Attrs().Name)
	}

	r.state.Memberships[connID] = record
	if err := r.save(); err != nil {
		delete(r.state.Memberships, connID)

		return err
	}

	if err := netlink.LinkSetMasterByIndex(slave, master.Attrs().Index); err != nil {
		slog.Warn(
			"attach link to bridge failed",
			"link",
			slave.Attrs().Name,
			"master",
			master.Attrs().Name,
			"err",
			err,
		)

		return fmt.Errorf("attach %s to %s: %w", slave.Attrs().Name, master.Attrs().Name, err)
	}

	return nil
}

func (r *OwnedLinkReconciler) detachPriorBridgeMaster(connID string, slave netlink.Link) error {
	if slave.Attrs().MasterIndex == 0 {
		return nil
	}

	record, recorded := r.state.Memberships[connID]
	if !recorded {
		slog.Warn(
			"unrecorded bridge membership",
			"link",
			slave.Attrs().Name,
			"err",
			errBridgeMembershipUnrecorded,
		)

		return fmt.Errorf("%w: %s", errBridgeMembershipUnrecorded, slave.Attrs().Name)
	}

	prior, err := netlink.LinkByIndex(slave.Attrs().MasterIndex)
	if err != nil {
		slog.Warn("recorded bridge master lookup failed", "link", slave.Attrs().Name, "err", err)

		return fmt.Errorf("find recorded bridge master: %w", err)
	}

	if !r.matchesRecordedMaster(prior, record) {
		slog.Warn(
			"bridge membership outside ownership record",
			"link",
			slave.Attrs().Name,
			"err",
			errBridgeMembershipOutside,
		)

		return fmt.Errorf("%w: %s", errBridgeMembershipOutside, slave.Attrs().Name)
	}

	return r.detach(connID)
}

func (r *OwnedLinkReconciler) detach(connID string) error {
	record, ok := r.state.Memberships[connID]
	if !ok {
		return nil
	}

	links, err := netlink.LinkList()
	if err != nil {
		slog.Warn("bridge member listing failed", "connection_id", connID, "err", err)

		return fmt.Errorf("list bridge members: %w", err)
	}

	var slave netlink.Link

	for _, link := range links {
		if link.Attrs().MasterIndex == 0 {
			continue
		}

		if matchesRecordedSlave(link, record) {
			if slave != nil {
				slog.Warn(
					"membership matches multiple slaves",
					"connection_id",
					connID,
					"err",
					errMembershipMatchesMulti,
				)

				return fmt.Errorf("%w: %s", errMembershipMatchesMulti, connID)
			}

			slave = link
		}
	}

	if slave != nil && slave.Attrs().MasterIndex != 0 {
		master, err := netlink.LinkByIndex(slave.Attrs().MasterIndex)
		if err != nil {
			slog.Warn("current bridge master lookup failed", "link", slave.Attrs().Name, "err", err)

			return fmt.Errorf("find current bridge master: %w", err)
		}

		if !r.matchesRecordedMaster(master, record) {
			slog.Warn(
				"bridge membership changed",
				"connection_id",
				connID,
				"err",
				errBridgeMembershipChanged,
			)

			return fmt.Errorf("%w: %s", errBridgeMembershipChanged, connID)
		}

		if err := netlink.LinkSetNoMaster(slave); err != nil {
			slog.Warn("detach link from bridge failed", "link", slave.Attrs().Name, "err", err)

			return fmt.Errorf("detach %s from bridge: %w", slave.Attrs().Name, err)
		}
	}

	delete(r.state.Memberships, connID)
	if err := r.save(); err != nil {
		r.state.Memberships[connID] = record

		return err
	}

	return nil
}

func (r *OwnedLinkReconciler) prune(
	ctx context.Context,
	owned map[string]interfaceintent.Connection,
) ([]OwnedLinkResult, error) {
	var results []OwnedLinkResult
	if err := r.pruneMemberships(owned); err != nil {
		return results, err
	}

	for {
		if err := ctx.Err(); err != nil {
			slog.Warn("owned link prune canceled", "err", err)

			return results, fmt.Errorf("prune owned links: %w", err)
		}

		links, err := netlink.LinkList()
		if err != nil {
			slog.Warn("owned link prune listing failed", "err", err)

			return results, fmt.Errorf("list links for pruning: %w", err)
		}

		deleted, passResults, err := r.pruneVirtualPass(links, owned)
		results = append(results, passResults...)
		if err != nil {
			return results, err
		}

		if !deleted {
			return results, nil
		}
	}
}

func (r *OwnedLinkReconciler) pruneMemberships(owned map[string]interfaceintent.Connection) error {
	for connID := range r.state.Memberships {
		connection, exists := owned[connID]
		if exists && connection.Link != nil && connection.Link.BridgeMaster != "" {
			continue
		}

		if err := r.detach(connID); err != nil {
			return err
		}
	}

	return nil
}

func (r *OwnedLinkReconciler) pruneVirtualPass(
	links []netlink.Link,
	owned map[string]interfaceintent.Connection,
) (bool, []OwnedLinkResult, error) {
	var results []OwnedLinkResult

	for _, link := range links {
		if !isOwnedVirtualType(link.Type()) ||
			!strings.HasPrefix(link.Attrs().Alias, ownedAliasPrefix) {
			continue
		}

		connID, record, recorded := r.recordForAlias(link.Attrs().Alias)
		if !recorded {
			continue
		}

		if _, exists := owned[connID]; exists {
			continue
		}

		if !r.matchesPrunableVirtual(link, record) || hasLinkChildren(link, links) {
			continue
		}

		result := newOwnedLinkResult(connID, record.Name, OwnedLinkRemoved)
		result.ActualName, result.IfIndex, result.Operation = link.Attrs().Name, link.Attrs().Index, "delete"
		if err := netlink.LinkDel(link); err != nil {
			result.Status, result.Err = OwnedLinkFailed, fmt.Errorf(
				"delete owned link %s: %w",
				link.Attrs().Name,
				err,
			)
			results = append(results, result)

			continue
		}

		delete(r.state.Virtuals, connID)
		if err := r.save(); err != nil {
			return false, results, err
		}

		results = append(results, result)

		return true, results, nil
	}

	return false, results, nil
}

func (r *OwnedLinkReconciler) matchesPrunableVirtual(link netlink.Link, record virtualRecord) bool {
	if record.Complete {
		return r.matchesRecordedVirtual(link, record)
	}

	if record.Quarantined || record.BootID != r.bootID || record.Alias == "" ||
		link.Attrs().Alias != record.Alias || link.Type() != record.kernelType() ||
		link.Attrs().Name != record.TempName && link.Attrs().Name != record.Name {
		return false
	}

	if record.Kind == string(interfaceintent.KindBridge) ||
		record.Kind == string(interfaceintent.KindTunnel) {
		if record.TunnelProtocol == string(interfaceintent.TunnelProtocolVXLAN) {
			return matchesVXLANRecord(link, record) && r.matchesVXLANUnderlay(record)
		}

		return true
	}

	if record.Kind != string(interfaceintent.KindVLAN) ||
		link.Attrs().ParentIndex != record.ParentIndex {
		return false
	}

	vlan, ok := link.(*netlink.Vlan)
	if !ok || vlan.VlanId != int(record.VLANID) ||
		vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
		return false
	}

	parent, err := netlink.LinkByIndex(record.ParentIndex)

	return err == nil && r.matchesParentRecord(record, parent)
}

func (r *OwnedLinkReconciler) recordForAlias(alias string) (string, virtualRecord, bool) {
	for id, record := range r.state.Virtuals {
		if record.Alias == alias && record.Alias != "" {
			return id, record, true
		}
	}

	return "", virtualRecord{
		BootID:         "",
		ConnectionID:   "",
		Alias:          "",
		TempName:       "",
		Name:           "",
		Kind:           "",
		VLANID:         0,
		Parent:         "",
		ParentMAC:      "",
		ParentBoot:     "",
		ParentKind:     "",
		ParentName:     "",
		ParentIndex:    0,
		LinkIndex:      0,
		Complete:       false,
		Quarantined:    false,
		TunnelProtocol: "",
		TunnelRemote:   "",
		TunnelLocal:    "",
		TunnelTTL:      0,
		VXLAN:          nil,
	}, false
}

func hasLinkChildren(link netlink.Link, links []netlink.Link) bool {
	index := link.Attrs().Index

	for _, child := range links {
		attrs := child.Attrs()
		if attrs.MasterIndex == index {
			return true
		}

		// A reported link namespace identifies an index outside this namespace.
		if attrs.NetNsID >= 0 {
			continue
		}

		if vxlan, ok := child.(*netlink.Vxlan); ok && vxlan.VtepDevIndex == index {
			return true
		}

		if attrs.ParentIndex == index {
			return true
		}
	}

	return false
}
