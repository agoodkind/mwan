package npt

import "goodkind.io/mwan/daemon/internal/forwarding"

// ForwardingFailureImpact excludes IPv6 after failed NPT reconciliation.
// IPv4 translation readiness is independently verified against current rules.
func (*Module) ForwardingFailureImpact() forwarding.State {
	return forwarding.State{IPv4: false, IPv6: true}
}
