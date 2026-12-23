// Command mwan-daemon runs the Multi-WAN gateway
// daemon process lifecycle.
//
// Startup registers the kernel and Open vSwitch
// dataplane factories behind dataplane.Dataplane
// and lists seven top-level services in order:
// watch, health, restconf, bgp, card-metrics,
// api, and controller. The main loop runs in
// Controller.Run (loop.go).
//
// Example:
//
//	A network.json without an ovs section picks
//	the kernel dataplane and starts watch, health,
//	restconf, optional bgp, card-metrics, api,
//	and controller.
package main

import (
	"io"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/dataplane"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	ovsdp "goodkind.io/mwan/daemon/internal/dataplane/ovs"
	"goodkind.io/mwan/daemon/internal/runtime"
	"goodkind.io/mwan/daemon/networkload"
)

// runProcess builds the startup manifest and
// hands CLI arguments to runtime.RunProcess.
//
// Callstack: start > [manifest] > cli > daemon
//
// Called by:
//
//	OS exec -> main (main.go)
//
// Calls:
//   - daemonManifest (daemon.go)
//   - runtime.RunProcess (command_tree.go)
//
// What it does:
//  1. Builds the dataplane and service manifest.
//  2. Passes arguments, streams, and the manifest
//     into the runtime entrypoint.
func runProcess(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
	closer io.Closer,
) int {
	return runtime.RunProcess(
		arguments,
		input,
		output,
		diagnostics,
		logger,
		closer,
		daemonManifest(),
	)
}

// daemonManifest lists the dataplane factories
// and top-level services for mwan-daemon.
//
// Callstack: start > [manifest] > cli > daemon
//
// Called by:
//
//	main -> runProcess (daemon.go)
//
// Calls:
//   - kernel.New (kernel.go, factory)
//   - ovs.New (ovs.go, factory)
//   - WatchService, HealthService, RestconfService,
//     BGPService, CardMetricsService, APIService,
//     ControllerService (service.go)
//
// What it does:
//  1. Registers "kernel" and "ovs" dataplane
//     factories for selectDataplane to pick after
//     loading network.json.
//  2. Declares the seven top-level services in
//     startup order.
func daemonManifest() runtime.Manifest {
	return runtime.Manifest{
		Dataplanes: map[string]runtime.DataplaneFactory{
			dataplane.NameKernel: func(*networkload.Store) dataplane.Dataplane {
				return kerneldp.New()
			},
			dataplane.NameOVS: func(store *networkload.Store) dataplane.Dataplane {
				return ovsdp.New(store)
			},
		},
		Services: []runtime.Service{
			runtime.WatchService(),
			runtime.HealthService(),
			runtime.RestconfService(),
			runtime.BGPService(),
			runtime.CardMetricsService(),
			runtime.APIService(),
			runtime.ControllerService(),
		},
	}
}
