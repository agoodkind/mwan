package runtime

import (
	"goodkind.io/mwan/daemon/internal/dataplane"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	ovsdp "goodkind.io/mwan/daemon/internal/dataplane/ovs"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

// Service represents one top-level daemon subsystem managed by the startup
// manifest.
//
// Daemon startup builds a slice of Services (watch, restconf, bgp, api,
// controller) and starts or stops them in one declarative lifecycle order.
type Service interface {
	// Name returns the stable subsystem identifier used in lifecycle logs.
	Name() string
}

type dataplaneChoice struct {
	backend dataplane.Dataplane
}

// selectDataplane chooses the active forwarding backend once during startup or
// compares the candidate backend during SIGHUP reload.
//
// When loaded specifies an OVS section, selectDataplane returns the OVS
// dataplane backed by store; otherwise it returns the Linux kernel dataplane.
//
// Example:
//
//	A network.json without an ovs section selects kernel.New(), reporting
//	dataplane name "kernel".
func selectDataplane(
	loaded *networkjson.Config,
	store *networkload.Store,
) dataplaneChoice {
	if loaded != nil && loaded.OVS != nil && store != nil {
		return dataplaneChoice{backend: ovsdp.New(store)}
	}

	return dataplaneChoice{backend: kerneldp.New()}
}

// daemonServices declares the top-level subsystems started by mwan-daemon.
func daemonServices(
	watcher Service,
	publisher Service,
	metrics Service,
	speaker Service,
	apiSvc Service,
	ctrlSvc Service,
) []Service {
	services := []Service{watcher, publisher}
	if metrics != nil {
		services = append(services, metrics)
	}

	if speaker != nil {
		services = append(services, speaker)
	}

	return append(services, apiSvc, ctrlSvc)
}
