// Package controller runs the Linux gateway reconciliation controller.
//
// The controller reconciles configured modules, processes kernel link events,
// and publishes per-family forwarding status. The WAN role selects the module
// set at startup.
package controller
