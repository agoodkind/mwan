package ovsdb

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"

	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/core/ovsconfig"
)

// BridgePortNumbers resolves OpenFlow port numbers for configured ports that
// belong to bridge.
//
// What it does:
//  1. Matches configured port names against rows linked
//     to bridge.
//  2. Returns a map of port name to OpenFlow port number.
//
// Example:
//
//	bridge br-wan with port p0 (ofport 3) -> {"p0": 3}
func BridgePortNumbers(
	bridge *BridgeRow,
	ports []*PortRow,
	interfaces []*InterfaceRow,
	configured []ovsconfig.Port,
) map[string]uint32 {
	members := make(map[string]bool)

	for _, port := range ports {
		if slices.Contains(bridge.Ports, port.UUID) {
			for _, id := range port.Interfaces {
				members[id] = true
			}
		}
	}

	names := make(map[string]bool, len(configured))
	for _, port := range configured {
		names[port.Name] = true
	}

	numbers := make(map[string]uint32)

	for _, device := range interfaces {
		if members[device.UUID] && names[device.Name] && device.OpenFlow != nil &&
			*device.OpenFlow > 0 &&
			*device.OpenFlow <= math.MaxUint32 {
			numbers[device.Name] = uint32(*device.OpenFlow)
		}
	}

	return numbers
}

func localPort(name string) ovsconfig.Port {
	return ovsconfig.Port{
		Name:          name,
		Type:          internalPortType,
		OFPortRequest: nil,
		MTU:           nil,
		BFD:           nil,
		Options:       nil,
	}
}

func (device *InterfaceRow) verifyPortNumber(port ovsconfig.Port) error {
	if port.OFPortRequest == nil {
		return nil
	}

	want := *port.OFPortRequest
	if device.OFPortRequest == nil || *device.OFPortRequest != want {
		slog.Error(
			"Cannot change an existing OpenFlow port number",
			"interface",
			port.Name,
			"requested",
			want,
			"err",
			ErrRenumber,
		)

		return fmt.Errorf("interface %q requested %d: %w", port.Name, want, ErrRenumber)
	}

	if device.OpenFlow != nil && *device.OpenFlow > 0 && *device.OpenFlow != want {
		slog.Error(
			"OVS assigned a different port number",
			"interface",
			port.Name,
			"requested",
			want,
			"actual",
			*device.OpenFlow,
			"err",
			ErrRenumber,
		)

		return fmt.Errorf(
			"interface %q requested %d, OVS assigned %d: %w",
			port.Name,
			want,
			*device.OpenFlow,
			ErrRenumber,
		)
	}

	return nil
}

func reserveNumber(owners map[int]string, name string, number *int) error {
	if number == nil || *number <= 0 {
		return nil
	}

	if owner, exists := owners[*number]; exists && owner != name {
		slog.Error(
			"OpenFlow port number conflict",
			"first",
			owner,
			"second",
			name,
			"number",
			*number,
			"err",
			ErrPortNumber,
		)

		return fmt.Errorf(
			"interfaces %q and %q both use %d: %w",
			owner,
			name,
			*number,
			ErrPortNumber,
		)
	}

	owners[*number] = name

	return nil
}

// OVS can renumber a live port when another interface requests its number.
// Check the current bridge, including ports that this update would remove.
// The transaction rejects a concurrent assignment after the check.
func portNumberChecks(
	ctx context.Context,
	database DatabaseClient,
	bridge BridgeRow,
	current map[string]PortRow,
	ports []ovsconfig.Port,
	restoring bool,
) ([]ovsdb.Operation, error) {
	owners := make(map[int]string)
	requested := make(map[string]ovsconfig.Port)

	for _, port := range ports {
		if port.OFPortRequest == nil {
			continue
		}

		requested[port.Name] = port

		if err := reserveNumber(owners, port.Name, port.OFPortRequest); err != nil {
			return nil, err
		}
	}

	if len(owners) == 0 || bridge.UUID == "" {
		return nil, nil
	}

	now := 0
	checks, err := database.Where(&bridge).Wait(
		ovsdb.WaitConditionEqual,
		&now,
		&bridge,
		&bridge.Ports,
	)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS bridge membership check failed",
			"bridge",
			bridge.Name,
			"err",
			err,
		)

		return nil, fmt.Errorf("check bridge %q ports: %w", bridge.Name, err)
	}

	var interfaces []*InterfaceRow
	if err := ReadRows(ctx, database, &interfaces); err != nil {
		slog.ErrorContext(ctx, "OVS interface lookup failed", "bridge", bridge.Name, "err", err)

		return nil, fmt.Errorf("read OpenFlow ports on bridge %q: %w", bridge.Name, err)
	}

	byUUID := make(map[string]*InterfaceRow, len(interfaces))
	for _, device := range interfaces {
		byUUID[device.UUID] = device
	}

	for _, row := range current {
		guard, err := existingPortNumberGuard(
			ctx,
			database,
			row,
			byUUID,
			owners,
			requested,
			restoring,
		)
		if err != nil {
			return nil, err
		}

		checks = append(checks, guard...)
	}

	return checks, nil
}

func existingPortNumberGuard(
	ctx context.Context,
	database DatabaseClient,
	row PortRow,
	byUUID map[string]*InterfaceRow,
	owners map[int]string,
	requested map[string]ovsconfig.Port,
	restoring bool,
) ([]ovsdb.Operation, error) {
	device, exists := byUUID[row.Interfaces[0]]
	if !exists {
		slog.ErrorContext(
			ctx,
			"OVS port number lookup failed",
			"port",
			row.Name,
			"interface_id",
			row.Interfaces[0],
			"err",
			client.ErrNotFound,
		)

		return nil, fmt.Errorf("read OpenFlow port %q: %w", row.Name, client.ErrNotFound)
	}

	if !restoring {
		if err := device.verifyPortNumber(requested[row.Name]); err != nil {
			return nil, err
		}

		for _, number := range []*int{device.OpenFlow, device.OFPortRequest} {
			if err := reserveNumber(owners, row.Name, number); err != nil {
				return nil, err
			}
		}
	}

	now := 0
	guard, err := database.Where(device).Wait(
		ovsdb.WaitConditionEqual,
		&now,
		device,
		&device.OpenFlow,
		&device.OFPortRequest,
	)
	if err != nil {
		return nil, fmt.Errorf("check OpenFlow number on %q: %w", row.Name, err)
	}

	return guard, nil
}
