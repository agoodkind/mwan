package ovs

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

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

func (device *interfaceRow) verifyPortNumber(port ovsconfig.Port) error {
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
			errRenumber,
		)

		return fmt.Errorf("interface %q requested %d: %w", port.Name, want, errRenumber)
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
			errRenumber,
		)

		return fmt.Errorf(
			"interface %q requested %d, OVS assigned %d: %w",
			port.Name,
			want,
			*device.OpenFlow,
			errRenumber,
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
			errPortNumber,
		)

		return fmt.Errorf(
			"interfaces %q and %q both use %d: %w",
			owner,
			name,
			*number,
			errPortNumber,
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
	database databaseClient,
	bridge bridgeRow,
	current map[string]portRow,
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

	var interfaces []*interfaceRow
	if err := readRows(ctx, database, &interfaces); err != nil {
		slog.ErrorContext(ctx, "OVS interface lookup failed", "bridge", bridge.Name, "err", err)

		return nil, fmt.Errorf("read OpenFlow ports on bridge %q: %w", bridge.Name, err)
	}

	byUUID := make(map[string]*interfaceRow, len(interfaces))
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
	database databaseClient,
	row portRow,
	byUUID map[string]*interfaceRow,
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
