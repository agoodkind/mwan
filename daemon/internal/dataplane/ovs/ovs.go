// Package ovs implements the Open vSwitch OpenFlow dataplane.
package ovs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsreport"
	"goodkind.io/mwan/daemon/networkload"
)

var _ dataplane.RuleInspector = Dataplane{store: nil}

// Dataplane replaces Linux kernel forwarding modules with the ovs module
// immediately after resolver and reads OpenFlow counters from ovs-vswitchd.
type Dataplane struct {
	store *networkload.Store
}

// New returns the Open vSwitch dataplane backed
// by store for live rule reads.
//
// Callstack: start > daemon > [OVS] > loop
//
// Called by:
//
//	loadStartupState -> selectDataplane
//	(manifest.go)
//	newDocumentReloader -> selectDataplane
//	(manifest.go)
//
// Calls:
//   - none (returns Dataplane value)
//
// What it does:
//  1. Wraps store in an OVS Dataplane. When
//     store is nil, ReadRules reports OVS
//     inactive while module order stays OVS.
//
// Example:
//
//	Starting mwan-daemon with an ovs section
//	picks ovs.New and reports dataplane "ovs".
func New(store *networkload.Store) Dataplane {
	return Dataplane{store: store}
}

// Name returns the OVS dataplane identifier.
//
// Reload validation compares Name against the next loaded configuration and
// rejects a switch back to kernel routing without restarting mwan-daemon.
//
// Example:
//
//	GetStatus returns dataplane "ovs" on an Open vSwitch gateway.
func (Dataplane) Name() string {
	return dataplane.NameOVS
}

// ModuleNames swaps kernel forwarding modules
// for the ovs module right after resolver.
//
// Callstack: start > controller > [OVS] > loop
//
// Called by:
//
//	controller.New -> Config.moduleNames
//	(roles.go)
//
// Calls:
//   - none (filters base slice)
//
// What it does:
//  1. Drops npt, steering, and wan.routes.
//  2. Inserts ovs right after resolver so OpenFlow
//     updates run before firewall and BGP sessions.
//
// Example:
//
//	For role "wan", ModuleNames removes kernel
//	forwarding modules and runs ovs after resolver.
func (Dataplane) ModuleNames(base []string) []string {
	var active []string

	for _, name := range base {
		if name == "npt" || name == "steering" || name == "wan.routes" {
			continue
		}

		active = append(active, name)
		if name == "health" {
			active = append(active, "ovs")
		}
	}

	return active
}

// ReadRules reads installed OpenFlow rules and
// packet counters from ovs-vswitchd.
//
// Callstack: api > GetOVSRules > [OVS rules]
//
// Called by:
//
//	api.Server.GetOVSRules (daemon_rpc.go)
//
// Calls:
//   - store.Current (in networkload)
//   - ovs.ControlSocketPath (in tunnel_state.go)
//   - ovsreport.Read (in ovsreport)
//
// What it does:
//  1. Returns inactive when store or the ovs
//     config section is missing.
//  2. Resolves the OVS control socket path.
//  3. Reads bridge flows and packet counters.
//
// Example:
//
//	Running mwan-cli ovs-rules on an OVS gateway
//	returns the bridge name and rule counters.
func (d Dataplane) ReadRules(ctx context.Context) (bool, string, []ovsreport.Rule, error) {
	if d.store == nil {
		return false, "", nil, nil
	}

	current := d.store.Current()
	if current == nil || current.OVS == nil {
		return false, "", nil, nil
	}

	settings := *current.OVS
	ctlPath, err := ovs.ControlSocketPath(ctx, settings)
	if err != nil {
		slog.WarnContext(ctx, "daemon: resolve OVS control socket failed", "err", err)

		return true, settings.Bridge, nil, fmt.Errorf("OVS control socket path: %w", err)
	}

	timeout := time.Duration(settings.TimeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(ovsconfig.DefaultUpdateTimeoutMillis) * time.Millisecond
	}

	readCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rules, err := ovsreport.Read(readCtx, ctlPath, settings)
	if err != nil {
		slog.WarnContext(
			ctx,
			"daemon: read OVS rules failed",
			"bridge",
			settings.Bridge,
			"err",
			err,
		)

		return true, settings.Bridge, nil, fmt.Errorf("read OVS rules: %w", err)
	}

	return true, settings.Bridge, rules, nil
}
