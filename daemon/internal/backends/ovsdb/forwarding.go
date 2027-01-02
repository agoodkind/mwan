package ovsdb

// Port BFD status in OVSDB gates WAN health verdicts used by OpenFlow rules
// and wakes reconciliation whenever a monitored port's BFD forwarding state
// changes.
//
// Example:
//
//	port vx-a bfd_status:state=up, forwarding=false -> connection isp-a becomes unhealthy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/model"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

const (
	// BFDStatusStateKey is the OVSDB bfd_status key holding session state.
	BFDStatusStateKey = "state"
	bfdStatusStateUp  = "up"
	// BFDStatusForwardingKey is the OVSDB bfd_status key for forwarding.
	BFDStatusForwardingKey = "forwarding"
	bfdForwardingReason    = "OVS BFD forwarding changed"
)

// HasBFD reports whether any configured port enables BFD.
//
// What it does:
//  1. Scans ports for a non-nil BFD configuration block.
//
// Example:
//
//	port p0 with bfd enabled -> true
func HasBFD(ports []ovsconfig.Port) bool {
	for _, port := range ports {
		if port.BFD != nil {
			return true
		}
	}

	return false
}

// BFDForwarding reports whether device's BFD session is up and forwarding.
// A peer can report an upstream failure while the BFD session stays up.
//
// What it does:
//  1. Checks both state="up" and forwarding="true" in
//     device.BFDStatus.
//
// Example:
//
//	state=up, forwarding=true -> true
func BFDForwarding(device *InterfaceRow) bool {
	return device.BFDStatus[BFDStatusStateKey] == bfdStatusStateUp &&
		device.BFDStatus[BFDStatusForwardingKey] == bfdTrueValue
}

// ApplyBFD marks connections unhealthy when their configured BFD port is not
// forwarding.
// Use the same OVSDB snapshot for port numbers and BFD. Mwan combines active
// ISP health checks and BFD sessions for provider failover. In NVIDIA multiport
// mode, physical manager port p0 keeps reporting live inside OVS after a Linux
// admin-down command. A positive BFD result never overrides a failed or pending
// WAN probe.
//
// What it does:
//  1. Matches configured BFD ports against interfaces
//     and marks non-forwarding members unhealthy.
//
// Example:
//
//	BFD forwarding=false on p0 -> member marked unhealthy
func ApplyBFD(
	health map[string]wanstate.MemberHealth,
	ports []ovsconfig.Port,
	numbers map[string]uint32,
	interfaces []*InterfaceRow,
) {
	if health == nil || !HasBFD(ports) {
		return
	}

	devices := make(map[string]*InterfaceRow, len(interfaces))
	for _, device := range interfaces {
		devices[device.Name] = device
	}

	for _, port := range ports {
		if port.BFD == nil {
			continue
		}

		device := devices[port.Name]
		if numbers[port.Name] != 0 && device != nil && device.MatchesBFD(port.BFD) &&
			BFDForwarding(device) {
			continue
		}

		id := port.BFD.Connection
		member := health[id]
		member.Verdict = wanstate.HealthUnhealthy
		member.V4Verdict = wanstate.HealthUnhealthy
		member.V6Verdict = wanstate.HealthUnhealthy
		health[id] = member
	}
}

func forwardingBFDPort(row model.Model) string {
	device, ok := row.(*InterfaceRow)
	if !ok || !BFDForwarding(device) {
		return ""
	}

	return device.ExternalIDs[bfdOwnerKey]
}

// Use events only to wake the daemon. The installer reads current status
// even if the switch changes state again before reconciliation starts.
func bfdEvents(request func(string)) *cache.EventHandlerFuncs {
	changed := func(_ string, previous, current model.Model) {
		if request != nil && forwardingBFDPort(previous) != forwardingBFDPort(current) {
			request(bfdForwardingReason)
		}
	}

	return &cache.EventHandlerFuncs{
		AddFunc:    func(table string, row model.Model) { changed(table, nil, row) },
		UpdateFunc: changed,
		DeleteFunc: func(table string, row model.Model) { changed(table, row, nil) },
	}
}

// ReadBridgeDPID reads the datapath ID string for bridgeName from OVSDB.
//
// What it does:
//  1. Queries the Bridge row matching bridgeName.
//  2. Returns the stored datapath ID string or an error
//     when lookup fails.
//
// Example:
//
//	"br-wan" -> "0000020000000001"
func (database DatabaseClient) ReadBridgeDPID(
	ctx context.Context,
	bridgeName string,
) (string, error) {
	var bridge BridgeRow
	bridge.Name = bridgeName
	if err := database.Get(ctx, &bridge); err != nil {
		slog.ErrorContext(ctx, "Reading OVS bridge row failed", "bridge", bridgeName, "err", err)

		return "", fmt.Errorf("read bridge %s: %w", bridgeName, err)
	}

	if bridge.DatapathID == nil {
		return "", nil
	}

	return *bridge.DatapathID, nil
}

// WatchBFD monitors BFD forwarding changes and closes conn if OVSDB
// disconnects.
//
// What it does:
//  1. Polls OVSDB BFD status on pollInterval and invokes
//     request when forwarding state changes.
//  2. Closes conn if the OVSDB session disconnects.
//
// Example:
//
//	BFD forwarding flips down -> request invoked
func (database DatabaseClient) WatchBFD(
	conn net.Conn,
	pollInterval time.Duration,
	request func(string),
) func() {
	return WatchBFD(database, conn, pollInterval, request)
}

// WatchBFD monitors BFD forwarding changes and closes conn if OVSDB
// disconnects.
// A lost OVSDB subscription must also restart the OpenFlow monitor.
//
// What it does:
//  1. Polls OVSDB BFD status on pollInterval and invokes
//     request on changes.
//  2. Closes conn if the OVSDB session disconnects.
//
// Example:
//
//	BFD forwarding flips down -> request invoked
func WatchBFD(
	database DatabaseClient,
	conn net.Conn,
	pollInterval time.Duration,
	request func(string),
) func() {
	database.Cache().AddEventHandler(bfdEvents(request))
	var ticker *time.Ticker
	var poll <-chan time.Time
	if pollInterval > 0 {
		ticker = time.NewTicker(pollInterval)
		poll = ticker.C
	}

	stop := watchBFDDisconnect(
		database.Connected,
		database.CurrentEndpoint,
		database.DisconnectNotify(),
		conn,
		poll,
	)

	return func() {
		stop()
		if ticker != nil {
			ticker.Stop()
		}
	}
}

// WatchBFDDisconnect watches OVSDB connection drops and closes conn.
var WatchBFDDisconnect = watchBFDDisconnect

func watchBFDDisconnect(
	connected func() bool,
	currentEndpoint func() string,
	disconnect <-chan struct{},
	conn net.Conn,
	poll <-chan time.Time,
) func() {
	done := make(chan struct{})
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("OVSDB BFD monitor stopped", "err", recovered)
				_ = conn.Close()
			}
		}()

		for connected() && currentEndpoint() != "" {
			select {
			case <-done:
				return
			case <-disconnect:
				_ = conn.Close()

				return
			case <-poll:
			}
		}

		_ = conn.Close()
	}()

	return func() { close(done) }
}
