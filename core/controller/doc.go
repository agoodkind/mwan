// Package controller runs the gateway reconciliation controller.
//
// The controller reconciles configured modules, processes kernel link events,
// and publishes per-family forwarding status. The WAN role uses the configured
// module set at startup and on SIGHUP reload.
//
// Example:
//
//	When a WAN link gains a new IPv4 address via DHCP, netlink notifies the
//	controller. The controller runs the configured module pass, updates
//	routing and translation state, and publishes the resulting forwarding
//	status to wanstate.Store.
package controller
