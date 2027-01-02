package controller

import (
	"net/netip"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/connectionid"
)

const bgpSessionsModuleName = "bgp_sessions"

// BGPSessionEntry configures one external BGP session
// for the bgp_sessions module.
type BGPSessionEntry struct {
	WANRef

	Config        bgpsession.Config
	BackupFor     map[netip.Prefix][]connectionid.ID
	EndpointDest  string
	EndpointTable int
}

// ConfiguredBGPRoute defines one configured IPv6
// main-table route for bgp_sessions reconciliation.
type ConfiguredBGPRoute struct {
	Interface string
	Dest      string
	Via       string
	Metric    int
}

// BGPSessionsConfig lists configured external BGP
// sessions and IPv6 main-table routes.
type BGPSessionsConfig struct {
	OVSDataplane     bool
	Sessions         []BGPSessionEntry
	ConfiguredRoutes []ConfiguredBGPRoute
}

// ModuleConfigName returns the registry key selecting
// the bgp_sessions module.
//
// Callstack: config > moduleconfig > [controller]
//
// Called by:
//
//	Controller.New (loop.go)
//	moduleconfig.Build (roles.go)
//
// What it does:
//  1. Returns "bgp_sessions" to match the registered
//     BGP session module constructor.
//
// Example:
//
//	moduleconfig.Build stores BGPSessionsConfig
//	under key "bgp_sessions" in ModuleConfigSet.
func (BGPSessionsConfig) ModuleConfigName() string {
	return bgpSessionsModuleName
}
