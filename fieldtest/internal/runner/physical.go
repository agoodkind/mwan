package runner

// A physical port test changes Linux link state and
// measures packets on the wire while mwan is stopped.
// For example, a ping from a card Sub-Function can
// leave either physical port on the same bridge.

import (
	"context"
	"net/netip"
)

// PhysicalLinkProbe is optional because only a
// gateway with direct Linux port access can run
// an administrative link failure test.
type PhysicalLinkProbe interface {
	SetPhysicalLink(ctx context.Context, port string, up bool) error
	CheckPhysicalLink(ctx context.Context, bridge, port string, up bool) (bool, error)
	ProbePhysicalPath(
		ctx context.Context,
		source string,
		target netip.Addr,
		ports []string,
		count int,
	) (PhysicalPathReport, error)
}

// PhysicalPathReport pairs the wire counters with
// the hardware forwarding decision for one probe.
type PhysicalPathReport struct {
	Before   map[string]PortPhyCounters
	After    map[string]PortPhyCounters
	Datapath string
}
