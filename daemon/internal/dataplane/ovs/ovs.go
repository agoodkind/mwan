// Package ovs implements the Open vSwitch OpenFlow dataplane.
package ovs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/networkload"
)

// Dataplane replaces Linux kernel forwarding modules with the ovs module
// immediately after health and reads OpenFlow counters from ovs-vswitchd.
type Dataplane struct {
	store *networkload.Store
}

// New returns the Open vSwitch dataplane backed by store for rule inspection.
//
// Daemon startup calls New when network.json configures an OVS bridge. Passing
// a nil store leaves ReadOVSRules reporting OVS inactive while keeping module
// selection and OpenFlow readiness semantics active.
//
// Example:
//
//	Starting mwan-daemon with an ovs section in network.json selects ovs.New
//	and reports dataplane "ovs" in GetStatus.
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

// ModuleNames omits kernel-only forwarding modules and inserts ovs directly
// after health so OpenFlow group updates observe fresh probe verdicts.
//
// Controller startup calls ModuleNames when selecting modules to initialize.
//
// Example:
//
//	For role "wan", ModuleNames drops npt, wan.routes, and steering and places
//	ovs immediately after health.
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

// UsesOpenFlow reports true because OVS forwarding readiness depends on the
// last confirmed OpenFlow bundle update.
//
// Controller reconciliation calls UsesOpenFlow when choosing readiness rules.
//
// Example:
//
//	Reconciling an OVS gateway evaluates OpenFlow apply status alongside probe
//	verdicts captured when the bundle committed.
func (Dataplane) UsesOpenFlow() bool {
	return true
}

// ReadOVSRules queries ovs-vswitchd over its control socket for installed
// OpenFlow rules and offload packet counters.
//
// gRPC GetOVSRules calls ReadOVSRules using the latest OVS settings stored in
// networkload.Store.
//
// Example:
//
//	Running mwan-cli ovs-rules against an OVS gateway returns the bridge name
//	and per-rule packet counters from bridge/dump-flows.
func (d Dataplane) ReadOVSRules(ctx context.Context) (bool, string, []ovsreport.Rule, error) {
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
