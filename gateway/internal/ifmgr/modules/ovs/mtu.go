package ovs

// OVSDB updates interface MTUs separately from OpenFlow rule bundles.
// Keep both directions closed on affected ports until the two agree.
// Persist the original port flags before blocking. A retry after a lost
// commit reply must verify the current policy before it can resume traffic.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

const mtuBlockKey = "mwan-mtu-block"

var (
	errMTUCommitUnknown = errors.New(
		"cannot confirm the active OpenFlow rules after the MTU change",
	)
	errMTUBlocked = errors.New(
		"retry OVS setup before resuming traffic on the affected ports",
	)
	errMTUPortChange = errors.New(
		"apply changes to port membership, type or options separately from MTU changes",
	)
	errMTUControl = errors.New(
		"supply the bridge OpenFlow socket to change MTU on active ports",
	)
)

type mtuChange struct {
	guard    *portBlock
	bridge   bridgeRow
	previous []ovsconfig.Port
	original map[string]*int
	restored map[string]*int
	retry    bool
}

type savedMTUBlock struct {
	Ports    map[string]blockedPort `json:"ports"`
	Restored map[string]*int        `json:"restored,omitempty"`
}

func prepareMTUChange(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
) (*mtuChange, error) {
	var bridge bridgeRow
	bridge.Name = config.Bridge
	err := database.Get(ctx, &bridge)
	if errors.Is(err, client.ErrNotFound) {
		return nil, nil
	}

	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge lookup failed before changing MTU",
			"bridge",
			config.Bridge,
			"err",
			err,
		)

		return nil, fmt.Errorf("inspect bridge %q before MTU update: %w", config.Bridge, err)
	}

	_, retry := bridge.ExternalIDs[mtuBlockKey]
	if !retry && config.OpenFlow == nil && !slices.Contains(bridge.Protocols, "OpenFlow15") {
		return nil, nil
	}

	change := &mtuChange{
		bridge: bridge,
		previous: append(
			[]ovsconfig.Port{localPort(config.Bridge)},
			config.Ports...,
		),
		original: make(map[string]*int),
		restored: nil,
		retry:    retry,
		guard:    nil,
	}
	if retry {
		if err := change.recoverGuard(config.OpenFlow); err != nil {
			return nil, err
		}
	}

	numbers, err := change.snapshot(ctx, database, config.DatapathType)
	if err != nil || (!retry && len(numbers) == 0) {
		return nil, err
	}

	if retry {
		if err := change.checkRecovery(numbers); err != nil {
			return nil, err
		}

		// A failed release after a verified rollback leaves a safe starting
		// point. Clear that proof before another update can change the MTU.
		if !maps.EqualFunc(change.original, change.restored, equalMTU) {
			return change, nil
		}

		change.retry = false

		return change, change.save(ctx, database, nil)
	}

	if config.OpenFlow == nil || config.OpenFlow.Socket == "" || bridge.DatapathID == nil {
		return nil, errMTUControl
	}

	change.guard, err = preparePortBlock(ctx, config.OpenFlow.Socket, *bridge.DatapathID, numbers)
	if err != nil {
		return nil, err
	}

	return change, change.save(ctx, database, nil)
}

func equalMTU(actual, expected *int) bool {
	return actual != nil && expected != nil && *actual == *expected
}

func (change *mtuChange) save(
	ctx context.Context,
	database databaseClient,
	restored map[string]*int,
) error {
	encoded, err := json.Marshal(savedMTUBlock{
		Ports:    change.guard.Ports,
		Restored: restored,
	})
	if err != nil {
		slog.ErrorContext(ctx, "Cannot encode OpenFlow port flags", "err", err)

		return fmt.Errorf("save OpenFlow port flags: %w", err)
	}

	return change.record(ctx, database, string(encoded))
}

func (change *mtuChange) recoverGuard(config *ovsconfig.OpenFlowConfig) error {
	bridge := change.bridge
	if config == nil || config.Socket == "" || bridge.DatapathID == nil {
		return errMTUControl
	}

	var saved savedMTUBlock
	if err := json.Unmarshal([]byte(bridge.ExternalIDs[mtuBlockKey]), &saved); err != nil {
		slog.Error("OVS stored invalid port flags", "bridge", bridge.Name, "err", err)

		return fmt.Errorf("read %s on bridge %q: %w", mtuBlockKey, bridge.Name, err)
	}

	if len(saved.Ports) == 0 {
		return errMTUBlocked
	}

	change.guard = &portBlock{
		Socket:   config.Socket,
		BridgeID: *bridge.DatapathID,
		Ports:    saved.Ports,
	}
	change.restored = saved.Restored

	return nil
}

// MonitorAll populates the local cache before setup. Inspect the same snapshot
// for changes without querying the switch separately for each port.
func (change *mtuChange) snapshot(
	ctx context.Context,
	database databaseClient,
	datapath string,
) (map[string]uint32, error) {
	ports, err := ownedPorts(ctx, database, change.bridge, datapath)
	if err != nil {
		return nil, err
	}

	numbers := make(map[string]uint32)
	otherChanges := len(ports) != len(change.previous)

	for index, port := range change.previous {
		current, ok := ports[port.Name]
		if !ok {
			otherChanges = true

			continue
		}

		var device interfaceRow
		device.UUID = current.Interfaces[0]
		if err := database.Get(ctx, &device); err != nil {
			slog.ErrorContext(
				ctx,
				"OVS interface lookup failed",
				"interface",
				port.Name,
				"err",
				err,
			)

			return nil, fmt.Errorf("read current MTU on %q: %w", port.Name, err)
		}

		if device.Name != port.Name || device.Type != port.Type ||
			!maps.Equal(device.Options, optionMap(port.Options)) {
			otherChanges = true
		}

		if err := change.capture(&change.previous[index], &device, numbers); err != nil {
			return nil, err
		}
	}

	if otherChanges && (len(numbers) != 0 || change.retry) {
		return nil, errMTUPortChange
	}

	return numbers, nil
}

func (change *mtuChange) capture(
	port *ovsconfig.Port,
	device *interfaceRow,
	numbers map[string]uint32,
) error {
	if err := device.verifyPortNumber(*port); err != nil {
		return err
	}

	active := false
	if change.retry {
		_, active = change.guard.Ports[port.Name]
	}

	// A failed first attachment cannot forward traffic. Let OVS retry
	// with corrected options, unless recovery still requires this port.
	if !active && (device.matchesMTU(port.MTU) || device.OpenFlow == nil || *device.OpenFlow <= 0) {
		return nil
	}

	if device.OpenFlow == nil || *device.OpenFlow <= 0 || *device.OpenFlow > math.MaxUint32 {
		slog.Error(
			"Cannot block an interface without an OpenFlow port",
			"interface",
			port.Name,
			"err",
			errMissingPort,
		)

		return fmt.Errorf("guard MTU update on %q: %w", port.Name, errMissingPort)
	}

	numbers[port.Name] = uint32(*device.OpenFlow)
	if port.Name == change.bridge.Name {
		numbers[port.Name] = openflow15.P_LOCAL
	}

	port.MTU = device.MTURequest
	change.original[port.Name] = device.MTU

	return nil
}

func (change *mtuChange) checkRecovery(numbers map[string]uint32) error {
	if len(change.guard.Ports) != len(numbers) {
		return errMTUBlocked
	}

	for name, number := range numbers {
		if change.guard.Ports[name].Number != number {
			slog.Error(
				"OpenFlow port changed during MTU recovery",
				"port",
				name,
				"number",
				number,
				"err",
				errMTUBlocked,
			)

			return fmt.Errorf("port %q: %w", name, errMTUBlocked)
		}
	}

	return nil
}

func (change *mtuChange) record(ctx context.Context, database databaseClient, value string) error {
	bridge := &change.bridge
	query := database.Where(bridge)
	now := 0
	ops, err := query.Wait(ovsdb.WaitConditionEqual, &now, bridge, &bridge.ExternalIDs)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge ownership check failed",
			"bridge",
			bridge.Name,
			"err",
			err,
		)

		return fmt.Errorf("check bridge ownership before saving port flags: %w", err)
	}

	bridge.ExternalIDs = maps.Clone(bridge.ExternalIDs)
	if value == "" {
		delete(bridge.ExternalIDs, mtuBlockKey)
	} else {
		bridge.ExternalIDs[mtuBlockKey] = value
	}

	update, err := query.Update(bridge, &bridge.ExternalIDs)
	if err != nil {
		return fmt.Errorf("prepare OpenFlow port flags on bridge %q: %w", bridge.Name, err)
	}

	return transact(ctx, database, append(ops, update...))
}

func (change *mtuChange) cancel(
	parent context.Context,
	database databaseClient,
	timeout time.Duration,
	cause error,
) error {
	slog.ErrorContext(
		parent,
		"Failed to block ports for MTU change",
		"bridge",
		change.bridge.Name,
		"err",
		cause,
	)

	if change.retry {
		return errors.Join(errMTUBlocked, cause)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), timeout)
	defer cancel()
	if err := change.guard.cancel(ctx); err != nil {
		return errors.Join(errMTUBlocked, cause, err)
	}

	return errors.Join(cause, change.record(ctx, database, ""))
}

func (change *mtuChange) finish(
	parent context.Context,
	database databaseClient,
	timeout time.Duration,
	cause error,
) error {
	if cause != nil {
		slog.ErrorContext(
			parent,
			"OVS MTU change failed",
			"bridge",
			change.bridge.Name,
			"err",
			cause,
		)

		if change.retry || errors.Is(cause, errMTUCommitUnknown) {
			return errors.Join(errMTUBlocked, cause)
		}

		if err := change.rollback(parent, database, timeout); err != nil {
			return errors.Join(
				errMTUBlocked,
				cause,
				fmt.Errorf("restore previous port MTUs: %w", err),
			)
		}
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), timeout)
	defer cancel()
	if err := change.guard.restore(ctx); err != nil {
		return errors.Join(errMTUBlocked, cause, err)
	}

	return errors.Join(cause, change.record(ctx, database, ""))
}

func (change *mtuChange) rollback(
	parent context.Context,
	database databaseClient,
	timeout time.Duration,
) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), timeout)
	defer cancel()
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
		change.bridge,
		change.bridge.DatapathType,
		change.previous,
	)
	if err != nil {
		return err
	}

	if err := transact(ctx, database, operations); err != nil {
		return err
	}

	ticker := time.NewTicker(statusInterval)
	defer ticker.Stop()
	if err := waitForPorts(ctx, database, *root, change.previous, ticker.C); err != nil {
		return err
	}

	// Clearing a request can leave the effective MTU different from its old value.
	var interfaces []*interfaceRow
	if err := readRows(ctx, database, &interfaces); err != nil {
		return err
	}

	remaining := maps.Clone(change.original)

	for _, device := range interfaces {
		mtu := remaining[device.Name]
		if mtu != nil && !equalMTU(device.MTU, mtu) {
			slog.ErrorContext(
				ctx,
				"OVS did not restore the MTU",
				"interface",
				device.Name,
				"expected",
				*mtu,
				"err",
				errInterfaceConfig,
			)

			return fmt.Errorf(
				"interface %q: %w: expected MTU %d",
				device.Name,
				errInterfaceConfig,
				*mtu,
			)
		}

		delete(remaining, device.Name)
	}

	if len(remaining) > 0 {
		return errMissingPort
	}

	return change.save(ctx, database, change.original)
}
