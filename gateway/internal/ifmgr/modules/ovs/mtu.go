package ovs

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
	"goodkind.io/mwan/gateway/internal/bfd"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

const maxAssignableOFPort = 65279

type portSnapshot struct {
	bridge            bridgeRow
	ports             []ovsconfig.Port
	liveMTU           map[string]*int
	origOFPortRequest map[string]*int
	createdBridge     bool
	changed           bool
}

func snapshotBridgePorts(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
) (*portSnapshot, error) {
	var bridge bridgeRow
	bridge.Name = config.Bridge
	err := database.Get(ctx, &bridge)
	if errors.Is(err, client.ErrNotFound) {
		return &portSnapshot{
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

	byUUID := make(map[string]portRow, len(owned))
	for _, row := range owned {
		byUUID[row.UUID] = row
	}

	prior := make([]ovsconfig.Port, 0, len(bridge.Ports))

	liveMTU := make(map[string]*int, len(bridge.Ports))

	origOFPortRequest := make(map[string]*int, len(bridge.Ports))
	for _, portID := range bridge.Ports {
		row := byUUID[portID]
		var device interfaceRow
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

	return &portSnapshot{
		bridge:            bridge,
		ports:             prior,
		liveMTU:           liveMTU,
		origOFPortRequest: origOFPortRequest,
		createdBridge:     false,
		changed:           portsDiffer(prior, desired),
	}, nil
}

func (snapshot *portSnapshot) restore(
	parent context.Context,
	database databaseClient,
	timeout time.Duration,
	pollMillis uint32,
	alert slowAlert,
) error {
	rollbackParent := context.WithValue(context.WithoutCancel(parent), startupTimeoutKey{}, nil)
	ctx, cancel := startStartupTimeout(rollbackParent, timeout, alert.after)
	defer cancel()

	stopClose := closeOnContextDone(ctx, database.Client)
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

	return finishStartupError(rollbackParent, ctx, database.Client, notifySlow, err)
}

func (snapshot *portSnapshot) restorePorts(
	ctx context.Context,
	database databaseClient,
	pollMillis uint32,
	notifySlow func(),
) error {
	var roots []*switchRow
	if err := readRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return errSwitchRow
	}

	var bridge bridgeRow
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

	var interfaces []*interfaceRow
	if err := readRows(ctx, database, &interfaces); err != nil {
		slog.WarnContext(ctx, "OVS interface read failed during rollback", "err", err)

		return fmt.Errorf("read OVS interfaces during rollback: %w", err)
	}

	byName := make(map[string]*interfaceRow, len(interfaces))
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

func (snapshot *portSnapshot) applyRollbackPorts(
	ctx context.Context,
	database databaseClient,
	rollbackPorts []ovsconfig.Port,
	poll <-chan time.Time,
	notifySlow func(),
) error {
	var roots []*switchRow
	if err := readRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return errSwitchRow
	}

	var bridge bridgeRow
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

	events := watchCacheChanges(database.Client)
	if err := transact(ctx, database, operations); err != nil {
		return err
	}

	wait := portWait{
		events:     events,
		poll:       poll,
		disconnect: disconnectNotify(database.Client),
		deadline:   nil,
		onSlow:     notifySlow,
	}

	return waitForPortsWithLiveMTU(ctx, database, *root, rollbackPorts, snapshot.liveMTU, wait)
}

func (snapshot *portSnapshot) alreadyRestored(
	current map[string]portRow,
	byName map[string]*interfaceRow,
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

func (snapshot *portSnapshot) retainUnmodifiedDynamicRequests(
	current map[string]portRow,
	byName map[string]*interfaceRow,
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

func (snapshot *portSnapshot) portMatchesSnapshot(
	device *interfaceRow,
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

func (snapshot *portSnapshot) restoreUnpinnedLiveMTUs(
	ctx context.Context,
	database databaseClient,
	bridge bridgeRow,
	rollbackPorts []ovsconfig.Port,
	poll <-chan time.Time,
	notifySlow func(),
) error {
	if len(snapshot.liveMTU) == 0 {
		return nil
	}

	var interfaces []*interfaceRow
	if err := readRows(ctx, database, &interfaces); err != nil {
		slog.WarnContext(ctx, "OVS interface read failed before MTU rollback", "err", err)

		return fmt.Errorf("read OVS interfaces before MTU rollback: %w", err)
	}

	byName := make(map[string]*interfaceRow, len(interfaces))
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

	var roots []*switchRow
	if err := readRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return errSwitchRow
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

	events := watchCacheChanges(database.Client)
	if err := transact(ctx, database, operations); err != nil {
		return err
	}

	wait := portWait{
		events:     events,
		poll:       poll,
		disconnect: disconnectNotify(database.Client),
		deadline:   nil,
		onSlow:     notifySlow,
	}

	return waitForPortsWithLiveMTU(ctx, database, *root, resetPorts, snapshot.liveMTU, wait)
}

func (snapshot *portSnapshot) removeCreatedBridge(
	ctx context.Context,
	database databaseClient,
	pollMillis uint32,
	notifySlow func(),
) error {
	var bridge bridgeRow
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

	var roots []*switchRow
	if err := readRows(ctx, database, &roots); err != nil {
		return err
	}

	if len(roots) != 1 {
		return errSwitchRow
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
	events := watchCacheChanges(database.Client)
	if err := transact(ctx, database, operations); err != nil {
		return err
	}

	return waitForBridgeRemoval(ctx, database, *root, bridge.Name, events, pollMillis, notifySlow)
}

func waitForBridgeRemoval(
	ctx context.Context,
	database databaseClient,
	root switchRow,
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
		disconnect: disconnectNotify(database.Client),
		deadline:   nil,
		onSlow:     notifySlow,
	}

	for {
		var switches []*switchRow
		if err := readRows(ctx, database, &switches); err != nil {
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

func clonePortSnapshot(snapshot *portSnapshot) *portSnapshot {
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

	return &portSnapshot{
		bridge:            bridge,
		ports:             cloneOVSPorts(snapshot.ports),
		liveMTU:           liveMTU,
		origOFPortRequest: origRequests,
		createdBridge:     snapshot.createdBridge,
		changed:           snapshot.changed,
	}
}

func snapshotOwnedPorts(bridge string, snapshot *portSnapshot) []ovsconfig.Port {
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

func portBFD(device interfaceRow) *ovsconfig.BFD {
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
