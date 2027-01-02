package ovsdb

// Bridge setup snapshots the existing owned ports before reconciling OVSDB.
// If port reconciliation or OpenFlow installation fails after port changes,
// setup restores the prior port configuration in OVSDB.
//
// Example:
//
//	port p0 runs at MTU 1600 -> rejected MTU 9500 restores p0 to MTU 1600

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/ovsconfig"
)

const maxAssignableOFPort = 65279

// PortSnapshot captures bridge and port configuration before OVSDB changes so
// setup can roll back on failure.
type PortSnapshot struct {
	bridge            BridgeRow
	ports             []ovsconfig.Port
	liveMTU           map[string]*int
	origOFPortRequest map[string]*int
	createdBridge     bool
	changed           bool
}

// NewPortSnapshot constructs a PortSnapshot for dataplane/ovs tests.
//
// What it does:
//  1. Packages bridge, port, live MTU, and original
//     OFPortRequest values into a PortSnapshot.
//
// Example:
//
//	bridge br-wan with port p0 -> PortSnapshot
func NewPortSnapshot(
	bridge BridgeRow,
	ports []ovsconfig.Port,
	liveMTU map[string]*int,
	origOFPortRequest map[string]*int,
	createdBridge bool,
	changed bool,
) *PortSnapshot {
	return &PortSnapshot{
		bridge:            bridge,
		ports:             ports,
		liveMTU:           liveMTU,
		origOFPortRequest: origOFPortRequest,
		createdBridge:     createdBridge,
		changed:           changed,
	}
}

// Bridge returns the captured BridgeRow.
//
// What it does:
//  1. Returns the BridgeRow captured at snapshot time.
//
// Example:
//
//	snapshot of br-wan -> BridgeRow{Name: "br-wan"}
func (snapshot *PortSnapshot) Bridge() BridgeRow {
	return snapshot.bridge
}

// SetBridge updates the captured BridgeRow.
//
// What it does:
//  1. Replaces the stored BridgeRow on snapshot.
//
// Example:
//
//	updated bridge UUID -> stored on snapshot
func (snapshot *PortSnapshot) SetBridge(bridge BridgeRow) {
	snapshot.bridge = bridge
}

// Changed reports whether the bridge or port configuration differed from OVSDB.
//
// What it does:
//  1. Returns the changed flag recorded on snapshot.
//
// Example:
//
//	MTU drift detected -> true
func (snapshot *PortSnapshot) Changed() bool {
	return snapshot.changed
}

// SetChanged records whether the bridge or port configuration differed from
// OVSDB.
//
// What it does:
//  1. Sets the changed flag on snapshot.
//
// Example:
//
//	after port mutation -> changed=true
func (snapshot *PortSnapshot) SetChanged(changed bool) {
	snapshot.changed = changed
}

// CreatedBridge reports whether reconciliation created the bridge.
//
// What it does:
//  1. Returns true when setup created a new bridge row.
//
// Example:
//
//	fresh bridge setup -> true
func (snapshot *PortSnapshot) CreatedBridge() bool {
	return snapshot.createdBridge
}

// SetCreatedBridge records whether reconciliation created the bridge.
//
// What it does:
//  1. Sets the createdBridge flag on snapshot.
//
// Example:
//
//	new bridge created -> createdBridge=true
func (snapshot *PortSnapshot) SetCreatedBridge(created bool) {
	snapshot.createdBridge = created
}

// Ports returns the captured port slice.
//
// What it does:
//  1. Returns the port slice recorded at snapshot time.
//
// Example:
//
//	bridge br-wan with p0 -> []ovsconfig.Port{p0}
func (snapshot *PortSnapshot) Ports() []ovsconfig.Port {
	return snapshot.ports
}

// RetainUnmodifiedDynamicRequests preserves live OpenFlow port numbers for
// dynamic ports when the original configuration omitted an explicit request.
//
// What it does:
//  1. Checks each rollback port without an original
//     OFPortRequest.
//  2. Copies the live OpenFlow port number when the
//     interface already exists on the bridge.
//
// Example:
//
//	dynamic port live=5 -> rollbackPorts keeps OFPortRequest=5
func (snapshot *PortSnapshot) RetainUnmodifiedDynamicRequests(
	current map[string]PortRow,
	byName map[string]*InterfaceRow,
	rollbackPorts []ovsconfig.Port,
) {
	snapshot.retainUnmodifiedDynamicRequests(current, byName, rollbackPorts)
}

// PortsDiffer reports whether two port slices differ in setup configuration.
//
// What it does:
//  1. Compares prior and desired port slices for setup
//     configuration differences.
//
// Example:
//
//	changed port MTU -> true
func PortsDiffer(prior, desired []ovsconfig.Port) bool {
	return portsDiffer(prior, desired)
}

// CloneOptionalInt returns a copy of value when non-nil.
//
// What it does:
//  1. Allocates a new int holding *value when value is
//     non-nil, otherwise returns nil.
//
// Example:
//
//	pointer to 1500 -> independent pointer to 1500
func CloneOptionalInt(value *int) *int {
	return cloneOptionalInt(value)
}

// SnapshotBridgePorts captures the current bridge and port rows from OVSDB so
// setup can roll back changes if reconciliation or OpenFlow apply fails.
//
// What it does:
//  1. Reads the bridge, ports, and interfaces from
//     database.
//  2. Records live MTUs and original OFPortRequest values
//     for rollback comparison.
//
// Example:
//
//	bridge br-wan with port p0 MTU 1600 -> PortSnapshot
func SnapshotBridgePorts(
	ctx context.Context,
	database DatabaseClient,
	config ovsconfig.Config,
) (*PortSnapshot, error) {
	var bridge BridgeRow
	bridge.Name = config.Bridge
	err := database.Get(ctx, &bridge)
	if errors.Is(err, client.ErrNotFound) {
		return &PortSnapshot{
			bridge:            bridge,
			ports:             nil,
			liveMTU:           nil,
			origOFPortRequest: nil,
			createdBridge:     true,
			changed:           true,
		}, nil
	}

	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge lookup failed before snapshot",
			"bridge",
			config.Bridge,
			"err",
			err,
		)

		return nil, fmt.Errorf("inspect bridge %q before setup: %w", config.Bridge, err)
	}

	owned, err := ownedPorts(ctx, database, bridge, config.DatapathType)
	if err != nil {
		return nil, err
	}

	byUUID := make(map[string]PortRow, len(owned))
	for _, row := range owned {
		byUUID[row.UUID] = row
	}

	prior := make([]ovsconfig.Port, 0, len(bridge.Ports))

	liveMTU := make(map[string]*int, len(bridge.Ports))

	origOFPortRequest := make(map[string]*int, len(bridge.Ports))
	for _, portID := range bridge.Ports {
		row := byUUID[portID]
		var device InterfaceRow
		device.UUID = row.Interfaces[0]
		if err := database.Get(ctx, &device); err != nil {
			slog.ErrorContext(
				ctx,
				"OVS interface lookup failed during snapshot",
				"interface",
				row.Name,
				"err",
				err,
			)

			return nil, fmt.Errorf("read current port %q: %w", row.Name, err)
		}

		liveMTU[row.Name] = cloneOptionalInt(device.MTU)
		origOFPortRequest[row.Name] = cloneOptionalInt(device.OFPortRequest)
		prior = append(
			prior,
			ovsconfig.Port{
				Name: row.Name,
				Type: device.Type,
				OFPortRequest: livePortRequest(
					row.Name,
					config.Bridge,
					device.OpenFlow,
					device.OFPortRequest,
				),
				MTU:     cloneOptionalInt(device.MTURequest),
				BFD:     portBFD(device),
				Options: portOptions(device.Options),
			},
		)
	}

	desired := append([]ovsconfig.Port{localPort(config.Bridge)}, config.Ports...)

	return &PortSnapshot{
		bridge:            bridge,
		ports:             prior,
		liveMTU:           liveMTU,
		origOFPortRequest: origOFPortRequest,
		createdBridge:     false,
		changed:           portsDiffer(prior, desired),
	}, nil
}

// Restore rolls back bridge and port state to the captured snapshot.
//
// What it does:
//  1. Deletes a bridge created during setup or restores
//     prior ports, MTUs, and OFPortRequest values.
//
// Example:
//
//	failed MTU update -> prior port MTU 1600 restored
func (snapshot *PortSnapshot) Restore(
	parent context.Context,
	database DatabaseClient,
	timeout time.Duration,
	pollMillis uint32,
	alert SlowAlert,
) error {
	rollbackParent := context.WithoutCancel(parent)
	ctx, cancel := StartStartupTimeout(rollbackParent, timeout)
	defer cancel()

	stopClose := CloseOnContextDone(ctx, database)
	defer stopClose()

	notifySlow := alert.once()

	var err error
	if snapshot.createdBridge {
		err = snapshot.removeCreatedBridge(ctx, database, pollMillis, notifySlow)
	} else {
		err = snapshot.restorePorts(ctx, database, pollMillis, notifySlow)
	}

	if err == nil {
		return nil
	}

	return FinishStartupError(rollbackParent, ctx, database, notifySlow, err)
}

func (snapshot *PortSnapshot) restorePorts(
	ctx context.Context,
	database DatabaseClient,
	pollMillis uint32,
	notifySlow func(),
) error {
	var roots []*SwitchRow
	if err := ReadRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return ErrSwitchRow
	}

	var bridge BridgeRow
	bridge.Name = snapshot.bridge.Name
	if err := database.Get(ctx, &bridge); err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge lookup failed during rollback",
			"bridge",
			snapshot.bridge.Name,
			"err",
			err,
		)

		return fmt.Errorf("read bridge %q for rollback: %w", snapshot.bridge.Name, err)
	}

	current, err := ownedPorts(ctx, database, bridge, bridge.DatapathType)
	if err != nil {
		return err
	}

	var interfaces []*InterfaceRow
	if err := ReadRows(ctx, database, &interfaces); err != nil {
		slog.WarnContext(ctx, "OVS interface read failed during rollback", "err", err)

		return fmt.Errorf("read OVS interfaces during rollback: %w", err)
	}

	byName := make(map[string]*InterfaceRow, len(interfaces))
	for _, device := range interfaces {
		byName[device.Name] = device
	}

	rollbackPorts := cloneOVSPorts(snapshot.ports)
	if snapshot.alreadyRestored(current, byName, rollbackPorts) {
		return nil
	}

	snapshot.retainUnmodifiedDynamicRequests(current, byName, rollbackPorts)

	var poll <-chan time.Time
	if pollMillis > 0 {
		ticker := time.NewTicker(time.Duration(pollMillis) * time.Millisecond)
		defer ticker.Stop()
		poll = ticker.C
	}

	if err := snapshot.restoreUnpinnedLiveMTUs(
		ctx,
		database,
		bridge,
		rollbackPorts,
		poll,
		notifySlow,
	); err != nil {
		return err
	}

	return snapshot.applyRollbackPorts(ctx, database, rollbackPorts, poll, notifySlow)
}

func (snapshot *PortSnapshot) applyRollbackPorts(
	ctx context.Context,
	database DatabaseClient,
	rollbackPorts []ovsconfig.Port,
	poll <-chan time.Time,
	notifySlow func(),
) error {
	var roots []*SwitchRow
	if err := ReadRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return ErrSwitchRow
	}

	var bridge BridgeRow
	bridge.Name = snapshot.bridge.Name
	if err := database.Get(ctx, &bridge); err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge lookup failed during rollback",
			"bridge",
			snapshot.bridge.Name,
			"err",
			err,
		)

		return fmt.Errorf("read bridge %q for rollback: %w", snapshot.bridge.Name, err)
	}

	root := roots[0]
	operations, err := configurationChanges(
		ctx,
		database,
		root,
		bridge,
		bridge.DatapathType,
		rollbackPorts,
		true,
	)
	if err != nil {
		return err
	}

	events, stopWatch := WatchCacheChanges(database)
	defer stopWatch()
	if err := Transact(ctx, database, operations); err != nil {
		return err
	}

	wait := portWait{
		events:     events,
		poll:       poll,
		disconnect: DisconnectNotify(database.Client),
		onSlow:     notifySlow,
	}

	return waitForPortsWithLiveMTU(ctx, database, *root, rollbackPorts, snapshot.liveMTU, wait)
}

func (snapshot *PortSnapshot) alreadyRestored(
	current map[string]PortRow,
	byName map[string]*InterfaceRow,
	rollbackPorts []ovsconfig.Port,
) bool {
	if len(current) != len(rollbackPorts) {
		return false
	}

	for _, port := range rollbackPorts {
		if _, exists := current[port.Name]; !exists {
			return false
		}

		if !snapshot.portMatchesSnapshot(byName[port.Name], port) {
			return false
		}
	}

	return true
}

func (snapshot *PortSnapshot) retainUnmodifiedDynamicRequests(
	current map[string]PortRow,
	byName map[string]*InterfaceRow,
	rollbackPorts []ovsconfig.Port,
) {
	for index, port := range rollbackPorts {
		if snapshot.origOFPortRequest[port.Name] != nil {
			continue
		}

		if _, exists := current[port.Name]; !exists {
			continue
		}

		if snapshot.portMatchesSnapshot(byName[port.Name], port) {
			rollbackPorts[index].OFPortRequest = nil
		}
	}
}

func (snapshot *PortSnapshot) portMatchesSnapshot(
	device *InterfaceRow,
	port ovsconfig.Port,
) bool {
	if device == nil || (device.Error != nil && *device.Error != "") ||
		device.OpenFlow == nil || *device.OpenFlow <= 0 {
		return false
	}

	if port.OFPortRequest != nil && *device.OpenFlow != *port.OFPortRequest {
		return false
	}

	if !equalOptionalInt(device.OFPortRequest, snapshot.origOFPortRequest[port.Name]) {
		return false
	}

	if !device.matchesPortConfig(port) {
		return false
	}

	wantMTU := port.MTU
	if wantMTU == nil {
		wantMTU = snapshot.liveMTU[port.Name]
	}

	return wantMTU == nil || (device.MTU != nil && *device.MTU == *wantMTU)
}

func (snapshot *PortSnapshot) restoreUnpinnedLiveMTUs(
	ctx context.Context,
	database DatabaseClient,
	bridge BridgeRow,
	rollbackPorts []ovsconfig.Port,
	poll <-chan time.Time,
	notifySlow func(),
) error {
	if len(snapshot.liveMTU) == 0 {
		return nil
	}

	var interfaces []*InterfaceRow
	if err := ReadRows(ctx, database, &interfaces); err != nil {
		slog.WarnContext(ctx, "OVS interface read failed before MTU rollback", "err", err)

		return fmt.Errorf("read OVS interfaces before MTU rollback: %w", err)
	}

	byName := make(map[string]*InterfaceRow, len(interfaces))
	for _, device := range interfaces {
		byName[device.Name] = device
	}

	resetPorts := cloneOVSPorts(rollbackPorts)
	needsReset := false

	for index, port := range resetPorts {
		if port.MTU != nil {
			continue
		}

		wantMTU := snapshot.liveMTU[port.Name]
		if wantMTU == nil {
			continue
		}

		device := byName[port.Name]
		if device != nil && device.MTU != nil && *device.MTU == *wantMTU {
			continue
		}

		resetPorts[index].MTU = cloneOptionalInt(wantMTU)
		needsReset = true
	}

	if !needsReset {
		return nil
	}

	var roots []*SwitchRow
	if err := ReadRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return ErrSwitchRow
	}

	root := roots[0]
	operations, err := configurationChanges(
		ctx,
		database,
		root,
		bridge,
		bridge.DatapathType,
		resetPorts,
		true,
	)
	if err != nil {
		return err
	}

	events, stopWatch := WatchCacheChanges(database)
	defer stopWatch()
	if err := Transact(ctx, database, operations); err != nil {
		return err
	}

	wait := portWait{
		events:     events,
		poll:       poll,
		disconnect: DisconnectNotify(database.Client),
		onSlow:     notifySlow,
	}

	return waitForPortsWithLiveMTU(ctx, database, *root, resetPorts, snapshot.liveMTU, wait)
}

func (snapshot *PortSnapshot) removeCreatedBridge(
	ctx context.Context,
	database DatabaseClient,
	pollMillis uint32,
	notifySlow func(),
) error {
	var bridge BridgeRow
	bridge.Name = snapshot.bridge.Name
	err := database.Get(ctx, &bridge)
	if errors.Is(err, client.ErrNotFound) {
		return nil
	}

	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge lookup failed during created-bridge removal",
			"bridge",
			snapshot.bridge.Name,
			"err",
			err,
		)

		return fmt.Errorf("read created bridge %q for rollback: %w", snapshot.bridge.Name, err)
	}

	if _, err := ownedPorts(ctx, database, bridge, bridge.DatapathType); err != nil {
		return err
	}

	var roots []*SwitchRow
	if err := ReadRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return ErrSwitchRow
	}

	root := roots[0]
	now := 0
	switchQuery := database.Where(root)
	operations, err := switchQuery.Wait(
		ovsdb.WaitConditionEqual,
		&now,
		root,
		&root.NextConfig,
		&root.Bridges,
	)
	if err != nil {
		return fmt.Errorf("check OVSDB revision for bridge removal: %w", err)
	}

	remaining := make([]string, 0, len(root.Bridges))
	for _, bridgeUUID := range root.Bridges {
		if bridgeUUID != bridge.UUID {
			remaining = append(remaining, bridgeUUID)
		}
	}

	root.Bridges = remaining
	root.NextConfig++
	updateOps, err := switchQuery.Update(root, &root.NextConfig, &root.Bridges)
	if err != nil {
		return fmt.Errorf("prepare OVS bridge %q removal: %w", bridge.Name, err)
	}

	operations = append(operations, updateOps...)
	events, stopWatch := WatchCacheChanges(database)
	defer stopWatch()
	if err := Transact(ctx, database, operations); err != nil {
		return err
	}

	return waitForBridgeRemoval(ctx, database, *root, bridge.Name, events, pollMillis, notifySlow)
}

func waitForBridgeRemoval(
	ctx context.Context,
	database DatabaseClient,
	root SwitchRow,
	bridgeName string,
	events <-chan struct{},
	pollMillis uint32,
	notifySlow func(),
) error {
	var poll <-chan time.Time
	if pollMillis > 0 {
		ticker := time.NewTicker(time.Duration(pollMillis) * time.Millisecond)
		defer ticker.Stop()
		poll = ticker.C
	}

	wait := portWait{
		events:     events,
		poll:       poll,
		disconnect: DisconnectNotify(database.Client),
		onSlow:     notifySlow,
	}

	for {
		var switches []*SwitchRow
		if err := ReadRows(ctx, database, &switches); err != nil {
			wrapped := wait.wrapFailure(ctx, err)
			slog.WarnContext(
				ctx,
				"OVS status read failed after bridge removal",
				"bridge",
				bridgeName,
				"err",
				wrapped,
			)

			return fmt.Errorf("read OVS status after bridge removal: %w", wrapped)
		}

		if len(switches) == 1 && switches[0].UUID == root.UUID &&
			switches[0].CurrentConfig >= root.NextConfig {
			return nil
		}

		if waitErr := wait.next(ctx); waitErr != nil {
			slog.WarnContext(
				ctx,
				"OVS bridge removal wait failed",
				"bridge",
				bridgeName,
				"err",
				waitErr,
			)

			return fmt.Errorf("wait for OVS bridge %q removal: %w", bridgeName, waitErr)
		}
	}
}

func portsDiffer(prior, desired []ovsconfig.Port) bool {
	if len(prior) != len(desired) {
		return true
	}

	byName := make(map[string]ovsconfig.Port, len(prior))
	for _, port := range prior {
		byName[port.Name] = port
	}

	for _, port := range desired {
		existing, exists := byName[port.Name]
		if !exists {
			return true
		}

		if existing.Type != port.Type ||
			!maps.Equal(optionMap(existing.Options), optionMap(port.Options)) ||
			!equalOptionalInt(existing.MTU, port.MTU) ||
			!equalBFD(existing.BFD, port.BFD) {
			return true
		}
	}

	return false
}

func portOptions(values map[string]string) []ovsconfig.Option {
	if len(values) == 0 {
		return nil
	}

	options := make([]ovsconfig.Option, 0, len(values))
	for _, key := range slices.Sorted(maps.Keys(values)) {
		options = append(options, ovsconfig.Option{Name: key, Value: values[key]})
	}

	return options
}

func livePortRequest(portName, bridgeName string, portNumber, requested *int) *int {
	if portName == bridgeName {
		return nil
	}

	if portNumber != nil && *portNumber >= 1 && *portNumber <= maxAssignableOFPort {
		value := *portNumber

		return &value
	}

	if requested != nil && *requested >= 1 && *requested <= maxAssignableOFPort {
		return cloneOptionalInt(requested)
	}

	return nil
}

func cloneOVSPorts(ports []ovsconfig.Port) []ovsconfig.Port {
	if ports == nil {
		return nil
	}

	cloned := make([]ovsconfig.Port, len(ports))
	for index, port := range ports {
		port.OFPortRequest = cloneOptionalInt(port.OFPortRequest)
		port.MTU = cloneOptionalInt(port.MTU)
		if port.BFD != nil {
			bfdCopy := *port.BFD
			port.BFD = &bfdCopy
		}

		port.Options = slices.Clone(port.Options)
		cloned[index] = port
	}

	return cloned
}

func cloneOptionalInt(value *int) *int {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func cloneOptionalString(value *string) *string {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

// ClonePortSnapshot returns a deep copy of snapshot.
//
// What it does:
//  1. Copies ports, liveMTU, and origOFPortRequest maps
//     so callers cannot mutate snapshot.
//
// Example:
//
//	snapshot with 2 ports -> independent *PortSnapshot
func ClonePortSnapshot(snapshot *PortSnapshot) *PortSnapshot {
	if snapshot == nil {
		return nil
	}

	liveMTU := make(map[string]*int, len(snapshot.liveMTU))
	for name, mtu := range snapshot.liveMTU {
		liveMTU[name] = cloneOptionalInt(mtu)
	}

	origRequests := make(map[string]*int, len(snapshot.origOFPortRequest))
	for name, request := range snapshot.origOFPortRequest {
		origRequests[name] = cloneOptionalInt(request)
	}

	bridge := snapshot.bridge
	bridge.FailMode = cloneOptionalString(snapshot.bridge.FailMode)
	bridge.Ports = slices.Clone(snapshot.bridge.Ports)
	bridge.ExternalIDs = maps.Clone(snapshot.bridge.ExternalIDs)
	bridge.Controllers = slices.Clone(snapshot.bridge.Controllers)
	bridge.Protocols = slices.Clone(snapshot.bridge.Protocols)
	bridge.DatapathID = cloneOptionalString(snapshot.bridge.DatapathID)

	return &PortSnapshot{
		bridge:            bridge,
		ports:             cloneOVSPorts(snapshot.ports),
		liveMTU:           liveMTU,
		origOFPortRequest: origRequests,
		createdBridge:     snapshot.createdBridge,
		changed:           snapshot.changed,
	}
}

// SnapshotOwnedPorts returns the non-bridge ports captured in snapshot.
//
// What it does:
//  1. Filters snapshot.ports to exclude the internal
//     bridge port named bridge.
//
// Example:
//
//	bridge br-wan with p0 -> [p0]
func SnapshotOwnedPorts(bridge string, snapshot *PortSnapshot) []ovsconfig.Port {
	if snapshot == nil || snapshot.createdBridge {
		return nil
	}

	ports := make([]ovsconfig.Port, 0, len(snapshot.ports))
	for _, port := range snapshot.ports {
		if port.Name == bridge {
			continue
		}

		copied := port
		copied.OFPortRequest = cloneOptionalInt(snapshot.origOFPortRequest[port.Name])
		copied.MTU = cloneOptionalInt(port.MTU)
		if port.BFD != nil {
			bfdCopy := *port.BFD
			copied.BFD = &bfdCopy
		}

		copied.Options = slices.Clone(port.Options)
		ports = append(ports, copied)
	}

	return ports
}

func equalOptionalInt(left, right *int) bool {
	if left == nil || right == nil {
		return left == right
	}

	return *left == *right
}

func portBFD(device InterfaceRow) *ovsconfig.BFD {
	connection, managed := device.ExternalIDs[bfdOwnerKey]
	if !managed {
		return nil
	}

	var timers bfd.Timers
	if value, err := strconv.ParseUint(device.BFD[bfdMinTxKey], 10, 32); err == nil {
		timers.MinTxMillis = uint32(value)
	}

	if value, err := strconv.ParseUint(device.BFD[bfdMinRxKey], 10, 32); err == nil {
		timers.MinRxMillis = uint32(value)
	}

	if value, err := strconv.ParseUint(device.BFD[bfdMultKey], 10, 8); err == nil {
		timers.Multiplier = uint8(value)
	}

	return &ovsconfig.BFD{
		Timers:     timers,
		Connection: connection,
	}
}

func equalBFD(left, right *ovsconfig.BFD) bool {
	if left == nil || right == nil {
		return left == right
	}

	return *left == *right
}
