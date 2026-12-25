package npt

import "goodkind.io/mwan/daemon/internal/forwarding"

// ForwardingFailureImpact tells Controller during reconciliation error
// handling that an NPT failure affects IPv6 forwarding only.
//
// IPv4 translation readiness is verified independently against kernel
// nftables rules, so IPv4 remains unaffected by an NPTv6 error. It performs
// no I/O and always returns IPv4=false, IPv6=true.
//
// For example, when an NPTv6 tc attachment fails on enwan0:
//
//   - Controller marks IPv6 forwarding down for the affected pass.
//   - IPv4 forwarding stays up because NAPT44 readiness checks separately.
func (*Module) ForwardingFailureImpact() forwarding.State {
	return forwarding.State{IPv4: false, IPv6: true}
}
