package cardmetrics

// Read-only libovsdb queries read Open_vSwitch.other_config and Interface
// columns (mtu, mtu_request, link_state, ofport, bfd_status, statistics,
// options) from the local OVSDB Unix socket without invoking ovs-vsctl.
//
// Example:
//
//	Input:  OVSDB socket /run/openvswitch/db.sock and bridge br-wan
//	Output: OVSDBSample with bridge datapath_id, other_config, and per-interface state

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
)

type ovsdbSwitchRow struct {
	UUID        string            `ovsdb:"_uuid"`
	OtherConfig map[string]string `ovsdb:"other_config"`
}

type ovsdbBridgeRow struct {
	UUID       string   `ovsdb:"_uuid"`
	Name       string   `ovsdb:"name"`
	Ports      []string `ovsdb:"ports"`
	DatapathID *string  `ovsdb:"datapath_id"`
}

type ovsdbPortRow struct {
	UUID       string   `ovsdb:"_uuid"`
	Name       string   `ovsdb:"name"`
	Interfaces []string `ovsdb:"interfaces"`
}

type ovsdbInterfaceRow struct {
	UUID       string            `ovsdb:"_uuid"`
	Name       string            `ovsdb:"name"`
	Type       string            `ovsdb:"type"`
	LinkState  *string           `ovsdb:"link_state"`
	MTU        *int              `ovsdb:"mtu"`
	MTURequest *int              `ovsdb:"mtu_request"`
	OFPort     *int              `ovsdb:"ofport"`
	BFDStatus  map[string]string `ovsdb:"bfd_status"`
	Statistics map[string]int    `ovsdb:"statistics"`
	Options    map[string]string `ovsdb:"options"`
}

// OVSDBSample contains read-only switch and interface state read from OVSDB.
type OVSDBSample struct {
	Bridge      string
	DatapathID  string
	OtherConfig map[string]string
	Interfaces  map[string]OVSDBInterfaceInfo
}

// OVSDBInterfaceInfo holds OVSDB Interface columns for one bridge port.
type OVSDBInterfaceInfo struct {
	Name       string
	Type       string
	LinkState  string
	MTU        *int
	MTURequest *int
	OFPort     *int
	BFDStatus  map[string]string
	Statistics map[string]int
	Options    map[string]string
}

// CollectOVSDB connects to the local OVSDB Unix socket, selects switch, bridge,
// port, and interface rows for bridgeName, and closes the connection.
//
// Example:
//
//	Input:  socket "/run/openvswitch/db.sock", bridgeName "br-wan"
//	Output: OVSDBSample containing other_config and bridge member interfaces
func CollectOVSDB(ctx context.Context, socket, bridgeName string) (*OVSDBSample, error) {
	if socket == "" {
		return nil, nil
	}

	dbModel, err := model.NewClientDBModel(
		"Open_vSwitch",
		map[string]model.Model{
			"Open_vSwitch": new(ovsdbSwitchRow),
			"Bridge":       new(ovsdbBridgeRow),
			"Port":         new(ovsdbPortRow),
			"Interface":    new(ovsdbInterfaceRow),
		},
	)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: OVSDB model failed", "err", err)

		return nil, fmt.Errorf("create OVSDB model: %w", err)
	}

	conn, err := client.NewOVSDBClient(dbModel, client.WithEndpoint("unix:"+socket))
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: OVSDB client init failed", "socket", socket, "err", err)

		return nil, fmt.Errorf("init OVSDB client %s: %w", socket, err)
	}

	defer func() { conn.Close() }()

	stopClose := context.AfterFunc(ctx, conn.Close)
	defer stopClose()

	if err := conn.Connect(ctx); err != nil {
		slog.WarnContext(ctx, "cardmetrics: OVSDB connect failed", "socket", socket, "err", err)

		return nil, fmt.Errorf("connect OVSDB %s: %w", socket, err)
	}

	return readOVSDBSample(ctx, conn, bridgeName)
}

func readOVSDBSample(
	ctx context.Context,
	conn client.Client,
	bridgeName string,
) (*OVSDBSample, error) {
	rows := []model.Model{
		new(ovsdbSwitchRow),
		new(ovsdbBridgeRow),
		new(ovsdbPortRow),
		new(ovsdbInterfaceRow),
	}

	var ops []ovsdb.Operation

	for _, row := range rows {
		sel, err := conn.Select(row)
		if err != nil {
			slog.WarnContext(ctx, "cardmetrics: prepare OVSDB select failed", "err", err)

			return nil, fmt.Errorf("prepare OVSDB select: %w", err)
		}

		ops = append(ops, sel...)
	}

	results, err := conn.Transact(ctx, ops...)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: OVSDB select failed", "err", err)

		return nil, fmt.Errorf("select OVSDB rows: %w", err)
	}

	if _, err := ovsdb.CheckOperationResults(results, ops); err != nil {
		slog.WarnContext(ctx, "cardmetrics: OVSDB select rejected", "err", err)

		return nil, fmt.Errorf("OVSDB rejected select: %w", err)
	}

	var switches []*ovsdbSwitchRow
	var bridges []*ovsdbBridgeRow
	var ports []*ovsdbPortRow
	var ifaces []*ovsdbInterfaceRow

	if err := conn.GetSelectResults(ops[0:1], results[0:1], &switches); err != nil {
		slog.WarnContext(ctx, "cardmetrics: decode Open_vSwitch failed", "err", err)

		return nil, fmt.Errorf("decode Open_vSwitch: %w", err)
	}

	if err := conn.GetSelectResults(ops[1:2], results[1:2], &bridges); err != nil {
		slog.WarnContext(ctx, "cardmetrics: decode Bridge failed", "err", err)

		return nil, fmt.Errorf("decode Bridge: %w", err)
	}

	if err := conn.GetSelectResults(ops[2:3], results[2:3], &ports); err != nil {
		slog.WarnContext(ctx, "cardmetrics: decode Port failed", "err", err)

		return nil, fmt.Errorf("decode Port: %w", err)
	}

	if err := conn.GetSelectResults(ops[3:4], results[3:4], &ifaces); err != nil {
		slog.WarnContext(ctx, "cardmetrics: decode Interface failed", "err", err)

		return nil, fmt.Errorf("decode Interface: %w", err)
	}

	return buildOVSDBSample(bridgeName, switches, bridges, ports, ifaces), nil
}

func buildOVSDBSample(
	bridgeName string,
	switches []*ovsdbSwitchRow,
	bridges []*ovsdbBridgeRow,
	ports []*ovsdbPortRow,
	ifaces []*ovsdbInterfaceRow,
) *OVSDBSample {
	var sample OVSDBSample
	sample.Bridge = bridgeName
	sample.Interfaces = make(map[string]OVSDBInterfaceInfo)

	if len(switches) > 0 && len(switches[0].OtherConfig) > 0 {
		sample.OtherConfig = maps.Clone(switches[0].OtherConfig)
	}

	var bridge *ovsdbBridgeRow

	for _, candidate := range bridges {
		if candidate.Name == bridgeName {
			bridge = candidate

			break
		}
	}

	if bridge == nil {
		return &sample
	}

	if bridge.DatapathID != nil {
		sample.DatapathID = *bridge.DatapathID
	}

	memberIfaces := make(map[string]bool)

	for _, port := range ports {
		if !slices.Contains(bridge.Ports, port.UUID) {
			continue
		}

		for _, ifaceUUID := range port.Interfaces {
			memberIfaces[ifaceUUID] = true
		}
	}

	for _, iface := range ifaces {
		if !memberIfaces[iface.UUID] {
			continue
		}

		var info OVSDBInterfaceInfo
		info.Name = iface.Name
		info.Type = iface.Type
		if iface.LinkState != nil {
			info.LinkState = *iface.LinkState
		}

		if iface.MTU != nil {
			info.MTU = new(*iface.MTU)
		}

		if iface.MTURequest != nil {
			info.MTURequest = new(*iface.MTURequest)
		}

		if iface.OFPort != nil {
			info.OFPort = new(*iface.OFPort)
		}

		if len(iface.BFDStatus) > 0 {
			info.BFDStatus = maps.Clone(iface.BFDStatus)
		}

		if len(iface.Statistics) > 0 {
			info.Statistics = maps.Clone(iface.Statistics)
		}

		if len(iface.Options) > 0 {
			info.Options = maps.Clone(iface.Options)
		}

		sample.Interfaces[iface.Name] = info
	}

	return &sample
}
