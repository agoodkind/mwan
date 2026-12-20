package ovs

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
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

const (
	doca                = "doca"
	internalPortType    = "internal"
	secureMode          = "secure"
	requiredMTUBarriers = 2
)

var (
	errSwitchRow    = errors.New("initialize OVS with one Open_vSwitch row")
	errDatapath     = errors.New("check that ovs-vswitchd is running and supports this datapath")
	errDOCASettings = errors.New("OVS-DOCA setting is required")
	// DOCA 3.6.0 defaults an omitted hw-offload-ct-unidir-udp-enabled key to false.
	// The stock BlueField-2 image pre-sets true inside OVSDB.
	// Under UDP bursts, that setting froze a packet core for 16 seconds.
	// Mwan refuses to start while OVSDB enables that setting.
	errUnidirectionalUDP = errors.New(
		"set Open_vSwitch.other_config:hw-offload-ct-unidir-udp-enabled=false and restart ovs-vswitchd during maintenance",
	)
	errBridgeOwner    = errors.New("existing OVS bridge lacks mwan ownership")
	errBridgeSettings = errors.New(
		"match datapath-type, use secure fail mode, and leave controllers unset",
	)
	errPortOwner         = errors.New("OVS port must have one mwan managed interface")
	errInterfaceRejected = errors.New("OVS rejected interface options")
	errMissingPort       = errors.New("OVS did not assign an OpenFlow port")
	errInterfaceConfig   = errors.New("OVS interface differs from its configuration")
	errInterfaceMTU      = errors.New("OVS did not apply requested interface MTU")
	errPortNumber        = errors.New("choose an unused OpenFlow port number")
	errRenumber          = errors.New("set ofport-request only when creating a port")
)

type startupTimeoutKey struct{}

type slowAlert struct {
	after  func(time.Duration) <-chan time.Time
	onSlow func()
}

func (alert slowAlert) start(timeout time.Duration) <-chan time.Time {
	if timeout <= 0 {
		return nil
	}

	after := alert.after
	if after == nil {
		after = time.After
	}

	return after(timeout)
}

func (alert slowAlert) once() func() {
	if alert.onSlow == nil {
		return nil
	}

	var fired sync.Once

	return func() {
		fired.Do(alert.onSlow)
	}
}

func startStartupTimeout(
	parent context.Context,
	timeout time.Duration,
	after func(time.Duration) <-chan time.Time,
) (context.Context, context.CancelFunc) {
	if timeout <= 0 || parent.Value(startupTimeoutKey{}) != nil {
		return parent, func() {}
	}

	tagged := context.WithValue(parent, startupTimeoutKey{}, struct{}{})
	if after == nil {
		return context.WithTimeout(tagged, timeout)
	}

	ctx, cancel := context.WithCancelCause(tagged)
	timer := after(timeout)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "OVS startup timeout watcher panicked", "err", recovered)
			}
		}()

		select {
		case <-timer:
			cancel(context.DeadlineExceeded)
		case <-ctx.Done():
		}
	}()

	return ctx, func() { cancel(nil) }
}

func finishStartupError(
	parent context.Context,
	setupCtx context.Context,
	database client.Client,
	notifySlow func(),
	err error,
) error {
	if errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) {
		if notifySlow != nil {
			notifySlow()
		}

		closeDatabase(database)
		if !errors.Is(err, context.DeadlineExceeded) {
			slog.ErrorContext(setupCtx, "OVS startup timed out", "err", err)

			return errors.Join(context.DeadlineExceeded, err)
		}

		return err
	}

	if parent.Err() != nil {
		closeDatabase(database)

		return err
	}

	if isSocketCloseError(err) {
		if notifySlow != nil {
			notifySlow()
		}

		slog.ErrorContext(setupCtx, "OVSDB socket closed during setup", "err", err)
		closeDatabase(database)
	}

	return err
}

func reconcileBridge(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	alert slowAlert,
) error {
	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	setupCtx, cancel := startStartupTimeout(ctx, timeout, alert.after)
	defer cancel()

	stopClose := closeOnContextDone(setupCtx, database.Client)
	defer stopClose()

	notifySlow := alert.once()
	err := reconcileBridgeWithContext(setupCtx, database, config, notifySlow)
	if err == nil {
		return nil
	}

	return finishStartupError(ctx, setupCtx, database.Client, notifySlow, err)
}

func reconcileBridgeWithContext(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	notifySlow func(),
) error {
	root, err := readSwitch(ctx, database, config, requireMultiport)
	if err != nil {
		return err
	}

	var bridge bridgeRow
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

	ports := append(
		[]ovsconfig.Port{localPort(config.Bridge)},
		config.Ports...,
	)
	matches, err := bridgeMatches(ctx, database, bridge, config, ports)
	if err != nil || matches {
		return err
	}

	if err := validateExpressions(ctx, config); err != nil {
		return err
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

	events := watchCacheChanges(database.Client)
	if err := transact(ctx, database, operations); err != nil {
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
		disconnect: disconnectNotify(database.Client),
		deadline:   nil,
		onSlow:     notifySlow,
	}

	return waitForPorts(ctx, database, root, ports, wait)
}

func bridgeMatches(
	ctx context.Context,
	database databaseClient,
	bridge bridgeRow,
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

	return checkPorts(ctx, database, ports) == nil, nil
}

func readSwitch(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	checkMultiport func(context.Context, []ovsconfig.Port) error,
) (switchRow, error) {
	var rows []switchRow
	if err := database.List(ctx, &rows); err != nil {
		slog.ErrorContext(
			ctx,
			"OVS setup operation failed",
			"operation",
			"read Open_vSwitch row",
			"err",
			err,
		)

		return switchRow{}, fmt.Errorf("read Open_vSwitch row: %w", err)
	}

	if len(rows) != 1 {
		return switchRow{}, fmt.Errorf("%w; found %d rows", errSwitchRow, len(rows))
	}

	root := rows[0]
	if !slices.Contains(root.DatapathTypes, config.DatapathType) {
		return switchRow{}, fmt.Errorf("%w: %q", errDatapath, config.DatapathType)
	}

	if config.DatapathType != doca && config.Offload != doca {
		return root, nil
	}

	// DOCA 3.6.0 defaults an omitted hw-offload-ct-unidir-udp-enabled key to false.
	// The stock BlueField-2 image pre-sets true inside OVSDB, so reject explicit true.
	if strings.EqualFold(root.OtherConfig["hw-offload-ct-unidir-udp-enabled"], "true") {
		return switchRow{}, errUnidirectionalUDP
	}

	for _, key := range []string{"doca-init", "hw-offload"} {
		if !strings.EqualFold(root.OtherConfig[key], "true") {
			return switchRow{}, fmt.Errorf(
				"%w: Open_vSwitch.other_config:%s=true",
				errDOCASettings,
				key,
			)
		}
	}

	if err := checkMultiport(ctx, config.Ports); err != nil {
		return switchRow{}, fmt.Errorf("check OVS-DOCA multiport readiness: %w", err)
	}

	return root, nil
}

func configurationChanges(
	ctx context.Context,
	database databaseClient,
	root *switchRow,
	bridge bridgeRow,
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
	database databaseClient,
	root *switchRow,
	bridge bridgeRow,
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
	database databaseClient,
	bridge bridgeRow,
	datapath string,
) (map[string]portRow, error) {
	result := make(map[string]portRow, len(bridge.Ports))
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
		var port portRow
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
	database databaseClient,
	current portRow,
	port ovsconfig.Port,
	index int,
	restoring bool,
) (string, []ovsdb.Operation, error) {
	var device interfaceRow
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
	current = portRow{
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
	deadline   <-chan time.Time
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

	if isSocketCloseError(err) {
		wait.fireSlow()
	}

	return err
}

func (wait portWait) next(ctx context.Context) error {
	if ctx.Err() != nil {
		return wait.contextError(ctx)
	}

	select {
	case <-wait.deadline:
		wait.fireSlow()

		return context.DeadlineExceeded
	default:
	}

	select {
	case <-ctx.Done():
		return wait.contextError(ctx)
	case <-wait.deadline:
		wait.fireSlow()

		return context.DeadlineExceeded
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
	database databaseClient,
	root *switchRow,
	currentConfig int,
	mtuBarriers *int,
	ports []ovsconfig.Port,
	expectedLiveMTU map[string]*int,
	wait portWait,
) (bool, error) {
	portErr := checkPortsWithLiveMTU(ctx, database, ports, expectedLiveMTU)
	if portErr == nil {
		return true, nil
	}

	if errors.Is(portErr, errInterfaceRejected) || errors.Is(portErr, errRenumber) {
		return true, portErr
	}

	if ctx.Err() != nil || isSocketCloseError(portErr) {
		return true, wait.wrapFailure(ctx, portErr)
	}

	if errors.Is(portErr, errInterfaceMTU) {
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
	database databaseClient,
	root switchRow,
	ports []ovsconfig.Port,
	wait portWait,
) error {
	return waitForPortsWithLiveMTU(ctx, database, root, ports, nil, wait)
}

func waitForPortsWithLiveMTU(
	ctx context.Context,
	database databaseClient,
	root switchRow,
	ports []ovsconfig.Port,
	expectedLiveMTU map[string]*int,
	wait portWait,
) error {
	var portErr error
	mtuBarriers := 0

	for {
		var switches []*switchRow
		if err := readRows(ctx, database, &switches); err != nil {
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
	database databaseClient,
	root *switchRow,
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
		Table: "Open_vSwitch",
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
	if err := transact(ctx, database, []ovsdb.Operation{mutation}); err != nil {
		return err
	}

	root.NextConfig = max(root.NextConfig, currentConfig) + 1

	return nil
}

func checkPorts(ctx context.Context, database databaseClient, ports []ovsconfig.Port) error {
	return checkPortsWithLiveMTU(ctx, database, ports, nil)
}

func checkPortsWithLiveMTU(
	ctx context.Context,
	database databaseClient,
	ports []ovsconfig.Port,
	expectedLiveMTU map[string]*int,
) error {
	var interfaces []*interfaceRow
	if err := readRows(ctx, database, &interfaces); err != nil {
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

	byName := make(map[string]*interfaceRow, len(interfaces))
	for _, device := range interfaces {
		byName[device.Name] = device
	}

	for _, port := range ports {
		device := byName[port.Name]
		if device != nil && device.Error != nil && *device.Error != "" {
			return fmt.Errorf(
				"interface %q: %w: %s",
				port.Name,
				errInterfaceRejected,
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
				errInterfaceMTU,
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

func (device *interfaceRow) matchesPortConfig(port ovsconfig.Port) bool {
	mtuMatches := (port.MTU == nil && device.MTURequest == nil) ||
		(port.MTU != nil && device.MTURequest != nil && *device.MTURequest == *port.MTU)

	return device.Type == port.Type &&
		maps.Equal(device.Options, optionMap(port.Options)) &&
		device.matchesBFD(port.BFD) &&
		mtuMatches
}

func optionMap(options []ovsconfig.Option) map[string]string {
	result := make(map[string]string, len(options))
	for _, option := range options {
		result[option.Name] = option.Value
	}

	return result
}
