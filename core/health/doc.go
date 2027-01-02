// Package health probes each configured WAN uplink and publishes live
// per-family health verdicts to wanstate.Store.
//
// Each probe cycle tests IPv4 and IPv6 connectivity on every uplink using
// configured ICMP and HTTP targets. After consecutive probe failures meet the
// failure threshold, health marks that address family unhealthy in
// wanstate.Store so the controller updates routing policy.
//
// Example:
//
//	When uplink wan0 fails three consecutive IPv4 probes to 1.1.1.1 and
//	8.8.8.8, health updates wanstate.Store with wan0 IPv4 marked down while
//	keeping wan0 IPv6 healthy if IPv6 probes still succeed.
package health
