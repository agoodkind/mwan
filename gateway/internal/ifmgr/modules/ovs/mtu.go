package ovs

// Bridge setup snapshots the existing owned ports before reconciling OVSDB.
// If port reconciliation or OpenFlow installation fails after port changes,
// setup restores the prior port configuration in OVSDB.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

type portSnapshot struct {
	bridge  bridgeRow
	ports   []ovsconfig.Port
	changed bool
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
		return nil, nil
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

		prior = append(
			prior,
			ovsconfig.Port{
				Name:          row.Name,
				Type:          device.Type,
				OFPortRequest: livePortRequest(device.OpenFlow),
				MTU:           cloneOptionalInt(device.MTURequest),
				Options:       portOptions(device.Options),
			},
		)
	}

	desired := append([]ovsconfig.Port{localPort(config.Bridge)}, config.Ports...)

	return &portSnapshot{
		bridge:  bridge,
		ports:   prior,
		changed: portsDiffer(prior, desired),
	}, nil
}

func (snapshot *portSnapshot) restore(
	parent context.Context,
	database databaseClient,
	timeout time.Duration,
	pollMillis uint32,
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

	rollbackPorts := make([]ovsconfig.Port, len(snapshot.ports))
	allPresent := len(current) == len(snapshot.ports)

	for index, port := range snapshot.ports {
		if _, exists := current[port.Name]; exists {
			port.OFPortRequest = nil
		} else {
			allPresent = false
		}

		rollbackPorts[index] = port
	}

	if allPresent && checkPorts(ctx, database, rollbackPorts) == nil {
		return nil
	}

	root := roots[0]
	operations, err := configurationChanges(
		ctx,
		database,
		root,
		bridge,
		bridge.DatapathType,
		rollbackPorts,
	)
	if err != nil {
		return err
	}

	if err := transact(ctx, database, operations); err != nil {
		return err
	}

	ticker := time.NewTicker(time.Duration(pollMillis) * time.Millisecond)
	defer ticker.Stop()

	return waitForPorts(ctx, database, *root, rollbackPorts, ticker.C)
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
			!equalOptionalInt(existing.MTU, port.MTU) {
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

func livePortRequest(portNumber *int) *int {
	if portNumber == nil || *portNumber <= 0 {
		return nil
	}

	value := *portNumber

	return &value
}

func cloneOptionalInt(value *int) *int {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func equalOptionalInt(left, right *int) bool {
	if left == nil || right == nil {
		return left == right
	}

	return *left == *right
}

func snapshotOwnedPorts(bridgeName string, ports []ovsconfig.Port) []ovsconfig.Port {
	owned := make([]ovsconfig.Port, 0, len(ports))
	for _, port := range ports {
		if port.Name == bridgeName {
			continue
		}

		owned = append(owned, port)
	}

	return cloneOVSPorts(owned)
}
