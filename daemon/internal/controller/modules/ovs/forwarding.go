package ovs

// Port BFD status in OVSDB gates WAN health verdicts used by OpenFlow rules
// and wakes reconciliation whenever a monitored port's BFD forwarding state
// changes.
//
// Example:
//
//	port vx-a bfd_status:state=up, forwarding=false -> connection isp-a becomes unhealthy

import (
	"log/slog"
	"net"
	"time"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/model"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	bfdStatusStateKey      = "state"
	bfdStatusStateUp       = "up"
	bfdStatusForwardingKey = "forwarding"
	bfdForwardingReason    = "OVS BFD forwarding changed"
)

func hasBFD(ports []ovsconfig.Port) bool {
	for _, port := range ports {
		if port.BFD != nil {
			return true
		}
	}

	return false
}

// A peer can report an upstream failure while the BFD session stays up.
func bfdForwarding(device *interfaceRow) bool {
	return device.BFDStatus[bfdStatusStateKey] == bfdStatusStateUp &&
		device.BFDStatus[bfdStatusForwardingKey] == bfdTrueValue
}

// Use the same OVSDB snapshot for port numbers and BFD. Mwan combines active
// ISP health checks and BFD sessions for provider failover. In NVIDIA multiport
// mode, physical manager port p0 keeps reporting live inside OVS after a Linux
// admin-down command. A positive BFD result never overrides a failed or pending
// WAN probe.
func applyBFD(
	health map[string]wanstate.MemberHealth,
	ports []ovsconfig.Port,
	numbers map[string]uint32,
	interfaces []*interfaceRow,
) {
	if health == nil || !hasBFD(ports) {
		return
	}

	devices := make(map[string]*interfaceRow, len(interfaces))
	for _, device := range interfaces {
		devices[device.Name] = device
	}

	for _, port := range ports {
		if port.BFD == nil {
			continue
		}

		device := devices[port.Name]
		if numbers[port.Name] != 0 && device != nil && device.matchesBFD(port.BFD) &&
			bfdForwarding(device) {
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
	device, ok := row.(*interfaceRow)
	if !ok || !bfdForwarding(device) {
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

// A lost OVSDB subscription must also restart the OpenFlow monitor.
func watchBFD(
	database databaseClient,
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
