package runner

// Firewall and host TCP probe extension interfaces
// isolate nftables inspection and namespace TCP
// connectivity checks behind optional contracts.
//
// Example:
//
//	card-host-firewall-enforcement type-asserts
//	FirewallInspector on Gateway and HostTCPProbe
//	on Host to verify inet mwan_filter rules and
//	dropped data-port SSH connections.

import (
	"context"
	"net/netip"
	"time"
)

// FirewallInspector reads one nftables table from
// the gateway for control-plane verification.
type FirewallInspector interface {
	DumpFirewallTable(ctx context.Context, family, table string) (string, error)
}

// HostTCPProbe dials a TCP endpoint from inside a
// load-host network namespace to verify whether
// the gateway firewall accepts or drops traffic.
type HostTCPProbe interface {
	ProbeTCPConnect(
		ctx context.Context,
		nsName string,
		srcIP netip.Addr,
		target netip.AddrPort,
		timeout time.Duration,
	) (bool, error)
}
