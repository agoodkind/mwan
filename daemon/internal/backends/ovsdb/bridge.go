package ovsdb

// OVS setup reconciles the bridge and its ports through OVSDB. Before rule
// installation begins, ovs-vswitchd must apply the configuration and assign
// valid OpenFlow port numbers to the requested interfaces.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/core/ovsconfig"
)

const (
	doca                = "doca"
	internalPortType    = "internal"
	secureMode          = "secure"
	requiredMTUBarriers = 2
)

var (
	// ErrSwitchRow indicates OVS lacks a single Open_vSwitch root row.
	ErrSwitchRow = errors.New("initialize OVS with one Open_vSwitch row")
	errDatapath  = errors.New("check that ovs-vswitchd is running and supports this datapath")
	// ErrDOCASettings indicates a required OVS-DOCA setting is missing.
	ErrDOCASettings   = errors.New("OVS-DOCA setting is required")
	errDOCASettings   = ErrDOCASettings
	errBridgeOwner    = errors.New("existing OVS bridge lacks mwan ownership")
	errBridgeSettings = errors.New(
		"match datapath-type, use secure fail mode, and leave controllers unset",
	)
	errPortOwner = errors.New("OVS port must have one mwan managed interface")
	// ErrInterfaceRejected indicates OVS rejected interface options.
	ErrInterfaceRejected = errors.New("OVS rejected interface options")
	errMissingPort       = errors.New("OVS did not assign an OpenFlow port")
	errInterfaceConfig   = errors.New("OVS interface differs from its configuration")
	// ErrInterfaceMTU indicates OVS did not apply the requested interface MTU.
	ErrInterfaceMTU = errors.New("OVS did not apply requested interface MTU")
	// ErrPortNumber indicates a conflicting OpenFlow port number.
	ErrPortNumber = errors.New("choose an unused OpenFlow port number")
	// ErrRenumber indicates ofport-request was changed on an existing port.
	ErrRenumber = errors.New("set ofport-request only when creating a port")
)

// SlowAlert invokes OnSlow at most once when an OVSDB wait exceeds its
// deadline.
type SlowAlert struct {
	OnSlow func()
}

func (alert SlowAlert) once() func() {
	if alert.OnSlow == nil {
		return nil
	}

	var fired sync.Once

	return func() {
		fired.Do(alert.OnSlow)
	}
}

// StartStartupTimeout returns a child context bounded by timeout when
// positive.
//
// What it does:
//  1. Derives a timeout context when timeout is greater
//     than zero, otherwise returns parent unchanged.
//
// Example:
//
//	timeout 10s -> context expiring in 10 seconds
func StartStartupTimeout(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return parent, func() {}
	}

	return context.WithTimeout(parent, timeout)
}

// FinishStartupError wraps err and emits notifySlow when setupCtx expired.
//
// What it does:
//  1. Checks whether setupCtx timed out and calls
//     notifySlow before wrapping err.
//
// Example:
//
//	expired setupCtx -> notifySlow called, wrapped error
func FinishStartupError(
	parent context.Context,
	setupCtx context.Context,
	database DatabaseClient,
	notifySlow func(),
	err error,
) error {
	if errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) {
		if notifySlow != nil {
			notifySlow()
		}

		CloseDatabase(database)
		if !errors.Is(err, context.DeadlineExceeded) {
			slog.ErrorContext(setupCtx, "OVS startup timed out", "err", err)

			return errors.Join(context.DeadlineExceeded, err)
		}

		return err
	}

	if parent.Err() != nil {
		CloseDatabase(database)

		return err
	}

	if IsSocketCloseError(err) {
		if notifySlow != nil {
			notifySlow()
		}

		slog.ErrorContext(setupCtx, "OVSDB socket closed during setup", "err", err)
		CloseDatabase(database)
	}

	return err
}

// ReconcileHooks supplies optional host and parser checks invoked during
// bridge reconciliation without adding cross-backend imports to ovsdb.
type ReconcileHooks struct {
	CheckMultiport        func(context.Context, []ovsconfig.Port) error
	EnsurePacketTrapVeths func(context.Context, ovsconfig.Config) error
	ValidateExpressions   func(context.Context, ovsconfig.Config) error
}

// ReconcileBridge ensures the configured bridge and ports match config in
// OVSDB.
//
// What it does:
//  1. Reads the current bridge and port state from
//     database.
//  2. Applies the required OVSDB transactions to match
//     config and emits alert on slow calls.
//
// Example:
//
//	missing bridge br-wan -> created with configured ports
func ReconcileBridge(
	ctx context.Context,
	database DatabaseClient,
	config ovsconfig.Config,
	alert SlowAlert,
	hooks ReconcileHooks,
) error {
	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	setupCtx, cancel := StartStartupTimeout(ctx, timeout)
	defer cancel()

	stopClose := CloseOnContextDone(setupCtx, database)
	defer stopClose()

	notifySlow := alert.once()
	err := reconcileBridgeWithContext(setupCtx, database, config, notifySlow, hooks)
	if err == nil {
		return nil
	}

	return FinishStartupError(ctx, setupCtx, database, notifySlow, err)
}

func reconcileBridgeWithContext(
	ctx context.Context,
	database DatabaseClient,
	config ovsconfig.Config,
	notifySlow func(),
	hooks ReconcileHooks,
) error {
	root, err := ReadSwitch(ctx, database, config, hooks.CheckMultiport)
	if err != nil {
		return err
	}

	var bridge BridgeRow
	bridge.Name = config.Bridge
	lookupErr := database.Get(ctx, &bridge)
	if lookupErr != nil && !errors.Is(lookupErr, client.ErrNotFound) {
		slog.ErrorContext(
			ctx,
			"OVS bridge lookup failed",
			"bridge",
			config.Bridge,
			"err",
			lookupErr,
		)

		return fmt.Errorf("read OVS bridge %q: %w", config.Bridge, lookupErr)
	}

	if hooks.EnsurePacketTrapVeths != nil {
		if err := hooks.EnsurePacketTrapVeths(ctx, config); err != nil {
			return err
		}
	}

	ports := append(
		[]ovsconfig.Port{localPort(config.Bridge)},
		config.Ports...,
	)
	matches, err := bridgeMatches(ctx, database, bridge, config, ports)
	if err != nil || matches {
		return err
	}

	if hooks.ValidateExpressions != nil {
		if err := hooks.ValidateExpressions(ctx, config); err != nil {
			return err
		}
	}

	if config.OpenFlow != nil && !slices.Contains(bridge.Protocols, "OpenFlow15") {
		bridge.Protocols = append(bridge.Protocols, "OpenFlow15")
	}

	operations, err := configurationChanges(
		ctx,
		database,
		&root,
		bridge,
		config.DatapathType,
		ports,
		false,
	)
	if err != nil {
		return err
	}

	events, stopWatch := WatchCacheChanges(database)
	defer stopWatch()
	if err := Transact(ctx, database, operations); err != nil {
		return err
	}

	var poll <-chan time.Time
	if config.StatusPollMillis > 0 {
		ticker := time.NewTicker(time.Duration(config.StatusPollMillis) * time.Millisecond)
		defer ticker.Stop()
		poll = ticker.C
	}

	wait := portWait{
		events:     events,
		poll:       poll,
		disconnect: DisconnectNotify(database.Client),
		onSlow:     notifySlow,
	}

	return waitForPorts(ctx, database, root, ports, wait)
}

func bridgeMatches(
	ctx context.Context,
	database DatabaseClient,
	bridge BridgeRow,
	config ovsconfig.Config,
	ports []ovsconfig.Port,
) (bool, error) {
	if bridge.UUID == "" {
		return false, nil
	}

	current, err := ownedPorts(ctx, database, bridge, config.DatapathType)
	if err != nil || len(current) != len(ports) {
		return false, err
	}

	if config.OpenFlow != nil && !slices.Contains(bridge.Protocols, "OpenFlow15") {
		return false, nil
	}

	for _, port := range ports {
		if _, exists := current[port.Name]; !exists {
			return false, nil
		}
	}

	return CheckPorts(ctx, database, ports) == nil, nil
}

// ReadSwitch loads the root Open_vSwitch row and checks multiport settings.
//
// What it does:
//  1. Lists Open_vSwitch rows and rejects empty or
//     ambiguous tables.
//  2. Runs checkMultiport when configured.
//
// Example:
//
//	single Open_vSwitch row -> SwitchRow, nil
func ReadSwitch(
	ctx context.Context,
	database DatabaseClient,
	config ovsconfig.Config,
	checkMultiport func(context.Context, []ovsconfig.Port) error,
) (SwitchRow, error) {
	var rows []SwitchRow
	if err := database.List(ctx, &rows); err != nil {
		slog.ErrorContext(
			ctx,
			"OVS setup operation failed",
			"operation",
			"read Open_vSwitch row",
			"err",
			err,
		)

		return SwitchRow{}, fmt.Errorf("read Open_vSwitch row: %w", err)
	}

	if len(rows) != 1 {
		return SwitchRow{}, fmt.Errorf("%w; found %d rows", ErrSwitchRow, len(rows))
	}

	root := rows[0]
	if !slices.Contains(root.DatapathTypes, config.DatapathType) {
		return SwitchRow{}, fmt.Errorf("%w: %q", errDatapath, config.DatapathType)
	}

	if config.DatapathType != doca && config.Offload != doca {
		return root, nil
	}

	for _, key := range []string{"doca-init", "hw-offload", "hw-offload-ct-ipv6-enabled"} {
		if !strings.EqualFold(root.OtherConfig[key], "true") {
			return SwitchRow{}, fmt.Errorf(
				"%w: Open_vSwitch.other_config:%s=true",
				errDOCASettings,
				key,
			)
		}
	}

	if err := checkMultiport(ctx, config.Ports); err != nil {
		return SwitchRow{}, fmt.Errorf("check OVS-DOCA multiport readiness: %w", err)
	}

	return root, nil
}

func configurationChanges(
	ctx context.Context,
	database DatabaseClient,
	root *SwitchRow,
	bridge BridgeRow,
	datapath string,
	ports []ovsconfig.Port,
	restoring bool,
) ([]ovsdb.Operation, error) {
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
		slog.ErrorContext(ctx, "OVSDB revision check failed", "err", err)

		return nil, fmt.Errorf("check OVSDB configuration revision: %w", err)
	}

	current, err := ownedPorts(ctx, database, bridge, datapath)
	if err != nil {
		return nil, err
	}

	checks, err := portNumberChecks(ctx, database, bridge, current, ports, restoring)
	if err != nil {
		return nil, err
	}

	operations = append(operations, checks...)

	bridge.Ports = make([]string, 0, len(ports))
	for index, port := range ports {
		portID, changes, err := portChanges(
			ctx,
			database,
			current[port.Name],
			port,
			index,
			restoring,
		)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"OVS setup operation failed",
				"operation",
				"prepare OVS port",
				"err",
				err,
			)

			return nil, fmt.Errorf("prepare OVS port %q: %w", port.Name, err)
		}

		bridge.Ports = append(bridge.Ports, portID)
		operations = append(operations, changes...)
	}

	changes, err := bridgeChanges(ctx, database, root, bridge, datapath)
	if err != nil {
		return nil, err
	}

	operations = append(operations, changes...)

	root.NextConfig++
	changes, err = switchQuery.Update(root, &root.NextConfig, &root.Bridges)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS setup operation failed",
			"operation",
			"prepare OVSDB configuration revision",
			"err",
			err,
		)

		return nil, fmt.Errorf("prepare OVSDB configuration revision: %w", err)
	}

	return append(operations, changes...), nil
}

func bridgeChanges(
	ctx context.Context,
	database DatabaseClient,
	root *SwitchRow,
	bridge BridgeRow,
	datapath string,
) ([]ovsdb.Operation, error) {
	if bridge.UUID != "" {
		changes, err := database.Where(&bridge).Update(&bridge, &bridge.Ports, &bridge.Protocols)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"OVS bridge port update preparation failed",
				"bridge",
				bridge.Name,
				"err",
				err,
			)

			return nil, fmt.Errorf("update OVS bridge %q ports: %w", bridge.Name, err)
		}

		return changes, nil
	}

	bridge.UUID = "mwan_bridge"
	bridge.DatapathType = datapath
	mode := secureMode
	bridge.FailMode = &mode
	bridge.ExternalIDs = map[string]string{ownerKey: ownerValue}
	changes, err := database.Create(&bridge)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge creation preparation failed",
			"bridge",
			bridge.Name,
			"err",
			err,
		)

		return nil, fmt.Errorf("prepare OVS bridge %q: %w", bridge.Name, err)
	}

	root.Bridges = append(root.Bridges, bridge.UUID)

	return changes, nil
}

func ownedPorts(
	ctx context.Context,
	database DatabaseClient,
	bridge BridgeRow,
	datapath string,
) (map[string]PortRow, error) {
	result := make(map[string]PortRow, len(bridge.Ports))
	if bridge.UUID == "" {
		return result, nil
	}

	if bridge.ExternalIDs[ownerKey] != ownerValue {
		return nil, fmt.Errorf("bridge %q: %w", bridge.Name, errBridgeOwner)
	}

	if bridge.DatapathType != datapath || bridge.FailMode == nil ||
		*bridge.FailMode != secureMode || len(bridge.Controllers) != 0 {
		return nil, fmt.Errorf("bridge %q: %w", bridge.Name, errBridgeSettings)
	}

	for _, portID := range bridge.Ports {
		var port PortRow
		port.UUID = portID
		if err := database.Get(ctx, &port); err != nil {
			slog.ErrorContext(
				ctx,
				"OVS port lookup failed",
				"bridge",
				bridge.Name,
				"port_id",
				portID,
				"err",
				err,
			)

			return nil, fmt.Errorf("read port %s on OVS bridge %q: %w", portID, bridge.Name, err)
		}

		if port.ExternalIDs[ownerKey] != ownerValue || len(port.Interfaces) != 1 {
			return nil, fmt.Errorf("port %q: %w", port.Name, errPortOwner)
		}

		result[port.Name] = port
	}

	return result, nil
}

func portChanges(
	ctx context.Context,
	database DatabaseClient,
	current PortRow,
	port ovsconfig.Port,
	index int,
	restoring bool,
) (string, []ovsdb.Operation, error) {
	var device InterfaceRow
	device.Name = port.Name
	device.Type = port.Type
	device.Options = optionMap(port.Options)
	device.MTURequest = port.MTU
	if current.UUID != "" {
		device.UUID = current.Interfaces[0]
		bfd, err := updateBFD(ctx, database, device.UUID, port.BFD)
		if err != nil {
			return "", nil, err
		}

		var changes []ovsdb.Operation
		if restoring {
			device.OFPortRequest = port.OFPortRequest
			changes, err = database.Where(&device).Update(
				&device,
				&device.Type,
				&device.Options,
				&device.MTURequest,
				&device.OFPortRequest,
			)
		} else {
			changes, err = database.Where(&device).Update(
				&device,
				&device.Type,
				&device.Options,
				&device.MTURequest,
			)
		}

		if err != nil {
			slog.ErrorContext(ctx, "OVS interface update preparation failed", "err", err)

			return "", nil, fmt.Errorf("prepare interface update: %w", err)
		}

		return current.UUID, append(bfd, changes...), nil
	}

	device.setBFD(port.BFD)
	device.OFPortRequest = port.OFPortRequest
	device.UUID = fmt.Sprintf("mwan_interface_%d", index)
	current = PortRow{
		UUID:        fmt.Sprintf("mwan_port_%d", index),
		Name:        port.Name,
		Interfaces:  []string{device.UUID},
		ExternalIDs: map[string]string{ownerKey: ownerValue},
	}
	interfaces, err := database.Create(&device)
	if err != nil {
		slog.ErrorContext(ctx, "OVS interface insert preparation failed", "err", err)

		return "", nil, fmt.Errorf("prepare interface insert: %w", err)
	}

	ports, err := database.Create(&current)
	if err != nil {
		slog.ErrorContext(ctx, "OVS port insert preparation failed", "err", err)

		return "", nil, fmt.Errorf("prepare port insert: %w", err)
	}

	return current.UUID, append(interfaces, ports...), nil
}

type portWait struct {
	events     <-chan struct{}
	poll       <-chan time.Time
	disconnect <-chan struct{}
	onSlow     func()
}

func (wait portWait) fireSlow() {
	if wait.onSlow != nil {
		wait.onSlow()
	}
}

func (wait portWait) contextError(ctx context.Context) error {
	err := context.Cause(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		wait.fireSlow()
		slog.WarnContext(ctx, "OVS readiness wait timed out", "err", err)

		return context.DeadlineExceeded
	}

	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}

	slog.WarnContext(ctx, "OVS readiness wait canceled", "err", err)

	return fmt.Errorf("OVS wait stopped: %w", err)
}

func (wait portWait) wrapFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		cause := wait.contextError(ctx)
		if !errors.Is(err, cause) {
			slog.WarnContext(
				ctx,
				"OVS readiness check failed after context end",
				"cause",
				cause,
				"err",
				err,
			)

			return errors.Join(cause, err)
		}

		return err
	}

	if IsSocketCloseError(err) {
		wait.fireSlow()
	}

	return err
}

func (wait portWait) next(ctx context.Context) error {
	if ctx.Err() != nil {
		return wait.contextError(ctx)
	}

	select {
	case <-ctx.Done():
		return wait.contextError(ctx)
	case <-wait.disconnect:
		if ctx.Err() != nil {
			return wait.contextError(ctx)
		}

		wait.fireSlow()

		return client.ErrNotConnected
	case <-wait.events:
		return nil
	case <-wait.poll:
		return nil
	}
}

func evaluateAppliedPorts(
	ctx context.Context,
	database DatabaseClient,
	root *SwitchRow,
	currentConfig int,
	mtuBarriers *int,
	ports []ovsconfig.Port,
	expectedLiveMTU map[string]*int,
	wait portWait,
) (bool, error) {
	portErr := CheckPortsWithLiveMTU(ctx, database, ports, expectedLiveMTU)
	if portErr == nil {
		return true, nil
	}

	if errors.Is(portErr, ErrInterfaceRejected) || errors.Is(portErr, ErrRenumber) {
		return true, portErr
	}

	if ctx.Err() != nil || IsSocketCloseError(portErr) {
		return true, wait.wrapFailure(ctx, portErr)
	}

	if errors.Is(portErr, ErrInterfaceMTU) {
		if err := syncMTUBarrier(
			ctx,
			database,
			root,
			currentConfig,
			mtuBarriers,
			portErr,
		); err != nil {
			return true, wait.wrapFailure(ctx, err)
		}
	}

	return false, portErr
}

func waitForPorts(
	ctx context.Context,
	database DatabaseClient,
	root SwitchRow,
	ports []ovsconfig.Port,
	wait portWait,
) error {
	return waitForPortsWithLiveMTU(ctx, database, root, ports, nil, wait)
}

func waitForPortsWithLiveMTU(
	ctx context.Context,
	database DatabaseClient,
	root SwitchRow,
	ports []ovsconfig.Port,
	expectedLiveMTU map[string]*int,
	wait portWait,
) error {
	var portErr error
	mtuBarriers := 0

	for {
		var switches []*SwitchRow
		if err := ReadRows(ctx, database, &switches); err != nil {
			slog.ErrorContext(
				ctx,
				"OVS setup operation failed",
				"operation",
				"read OVS configuration status",
				"err",
				err,
			)

			return fmt.Errorf("read OVS configuration status: %w", wait.wrapFailure(ctx, err))
		}

		if len(switches) == 1 && switches[0].UUID == root.UUID &&
			switches[0].CurrentConfig >= root.NextConfig {
			done, err := evaluateAppliedPorts(
				ctx,
				database,
				&root,
				switches[0].CurrentConfig,
				&mtuBarriers,
				ports,
				expectedLiveMTU,
				wait,
			)
			if done {
				return err
			}

			portErr = err
		}

		if waitErr := wait.next(ctx); waitErr != nil {
			if errors.Is(waitErr, client.ErrNotConnected) {
				return fmt.Errorf("wait for ovs-vswitchd to apply OVSDB configuration: %w", waitErr)
			}

			return fmt.Errorf(
				"wait for ovs-vswitchd to apply OVSDB configuration: %w",
				errors.Join(waitErr, portErr),
			)
		}
	}
}

func syncMTUBarrier(
	ctx context.Context,
	database DatabaseClient,
	root *SwitchRow,
	currentConfig int,
	barriers *int,
	portErr error,
) error {
	if *barriers >= requiredMTUBarriers {
		return portErr
	}

	*barriers++
	mutation := ovsdb.Operation{
		Op:    ovsdb.OperationMutate,
		Table: openVSwitchTable,
		Where: []ovsdb.Condition{
			ovsdb.NewCondition(
				"_uuid",
				ovsdb.ConditionEqual,
				ovsdb.UUID{GoUUID: root.UUID},
			),
		},
		Mutations: []ovsdb.Mutation{
			*ovsdb.NewMutation("next_cfg", ovsdb.MutateOperationAdd, 1),
		},
	}
	if err := Transact(ctx, database, []ovsdb.Operation{mutation}); err != nil {
		return err
	}

	root.NextConfig = max(root.NextConfig, currentConfig) + 1

	return nil
}

// CheckPorts verifies that configured ports exist and match OVSDB rows.
//
// What it does:
//  1. Calls CheckPortsWithLiveMTU with no expected live
//     MTU map.
//
// Example:
//
//	matching OVSDB port rows -> nil error
func CheckPorts(ctx context.Context, database DatabaseClient, ports []ovsconfig.Port) error {
	return CheckPortsWithLiveMTU(ctx, database, ports, nil)
}

// CheckPortsWithLiveMTU verifies configured ports against expectedLiveMTU.
//
// What it does:
//  1. Reads Interface rows from database and checks each
//     configured port's MTU and options.
//
// Example:
//
//	port p0 live MTU 1500 != expected 9000 -> error
func CheckPortsWithLiveMTU(
	ctx context.Context,
	database DatabaseClient,
	ports []ovsconfig.Port,
	expectedLiveMTU map[string]*int,
) error {
	var interfaces []*InterfaceRow
	if err := ReadRows(ctx, database, &interfaces); err != nil {
		slog.ErrorContext(
			ctx,
			"OVS setup operation failed",
			"operation",
			"read OVS interface status",
			"err",
			err,
		)

		return fmt.Errorf("read OVS interface status: %w", err)
	}

	byName := make(map[string]*InterfaceRow, len(interfaces))
	for _, device := range interfaces {
		byName[device.Name] = device
	}

	for _, port := range ports {
		device := byName[port.Name]
		if device != nil && device.Error != nil && *device.Error != "" {
			return fmt.Errorf(
				"interface %q: %w: %s",
				port.Name,
				ErrInterfaceRejected,
				*device.Error,
			)
		}
	}

	derivedMTU := derivedInternalMTU(ports, expectedLiveMTU)
	for _, port := range ports {
		device := byName[port.Name]
		if device == nil || device.OpenFlow == nil || *device.OpenFlow <= 0 {
			return fmt.Errorf("interface %q: %w", port.Name, errMissingPort)
		}

		if err := device.verifyPortNumber(port); err != nil {
			return err
		}

		if !device.matchesPortConfig(port) {
			return fmt.Errorf("interface %q: %w", port.Name, errInterfaceConfig)
		}

		wantMTU := port.MTU
		var altInternalMTU *int
		if wantMTU == nil && expectedLiveMTU != nil {
			wantMTU = expectedLiveMTU[port.Name]
			if port.Type == internalPortType {
				altInternalMTU = derivedMTU
			}
		}

		if !matchesExpectedMTU(device.MTU, wantMTU, altInternalMTU) {
			got := "unset"
			if device.MTU != nil {
				got = strconv.Itoa(*device.MTU)
			}

			return fmt.Errorf(
				"interface %q: %w: got %s, want %d",
				port.Name,
				ErrInterfaceMTU,
				got,
				*wantMTU,
			)
		}
	}

	return nil
}

func derivedInternalMTU(ports []ovsconfig.Port, liveMTU map[string]*int) *int {
	var lowest *int

	for _, port := range ports {
		if port.Type == internalPortType && port.MTU == nil {
			continue
		}

		candidate := port.MTU
		if candidate == nil && liveMTU != nil {
			candidate = liveMTU[port.Name]
		}

		if candidate == nil {
			continue
		}

		if lowest == nil || *candidate < *lowest {
			value := *candidate
			lowest = &value
		}
	}

	return lowest
}

func matchesExpectedMTU(actual, want, alt *int) bool {
	if want == nil {
		return true
	}

	if actual == nil {
		return false
	}

	if *actual == *want {
		return true
	}

	return alt != nil && *actual == *alt
}

func (device *InterfaceRow) matchesPortConfig(port ovsconfig.Port) bool {
	mtuMatches := (port.MTU == nil && device.MTURequest == nil) ||
		(port.MTU != nil && device.MTURequest != nil && *device.MTURequest == *port.MTU)

	return device.Type == port.Type &&
		maps.Equal(device.Options, optionMap(port.Options)) &&
		device.MatchesBFD(port.BFD) &&
		mtuMatches
}

func optionMap(options []ovsconfig.Option) map[string]string {
	result := make(map[string]string, len(options))
	for _, option := range options {
		result[option.Name] = option.Value
	}

	return result
}
