package ovs

import (
	"context"
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

// FlowParser encodes and inspects OpenFlow match, action, and conntrack wire
// bytes using libopenvswitch or a test fake.
type FlowParser interface {
	ValidateFlowWire(data []byte) error
	MarshalText(kind ExpressionType, expression string, numbers map[string]uint32) ([]byte, error)
	FindGroupReference(data []byte, groups []uint32) (uint32, error)
	InspectActions(data []byte, bucket bool, tables *[256]byte) (BucketProgram, error)
	MarshalCTFlush(zone uint16, addr netip.Addr, matchReplyDst bool) ([]byte, error)
	ExtractCTNAT(data []byte, bucket bool) ([]CTNATBinding, error)
	ExtractDeleteLearned(data []byte) ([]DeleteLearnedTarget, error)
}

// DBClient defines the narrow database contract required by OVS setup,
// port reconciliation, BFD status reads, and OpenFlow port-number lookups.
type DBClient interface {
	Close()
	ReadBridgeSnapshot(ctx context.Context, bridgeName string) (BridgeSnapshot, error)
}

// BridgeSnapshot summarizes the bridge and interface state read from OVSDB.
type BridgeSnapshot struct {
	Name        string
	DatapathID  string
	PortNumbers map[string]uint32
}

// OpenFlowClient defines the narrow switch transport contract used to verify
// preserved flows and install atomic bundles.
type OpenFlowClient interface {
	ReadPreservedSwitch(ctx context.Context, settings ovsconfig.Config) (bool, error)
	ApplyRules(
		ctx context.Context,
		settings ovsconfig.Config,
		health map[string]wanstate.MemberHealth,
		refreshTable0 bool,
	) error
}

// CtlClient defines the narrow ovs-appctl/ovs-dpctl contract used by OVS.
type CtlClient interface {
	ControlSocketPath(ctx context.Context, settings ovsconfig.Config) (string, error)
	ReadTunnelNeighbors(ctx context.Context, settings ovsconfig.Config) ([]TunnelNeighbor, error)
}

// TunnelNeighbor stores one entry from ovs-appctl tnl/neigh/show.
type TunnelNeighbor struct {
	IP  netip.Addr
	MAC net.HardwareAddr
	Dev string
}

// LinkOps defines the narrow Linux link/neighbor contract used by OVS.
type LinkOps interface {
	LookupLocalMAC(ifName string) (net.HardwareAddr, error)
	EnsurePacketTrapVethPair(ctx context.Context, hostName, switchName string) error
}

// Clock abstracts monotonic time and timers for OVS worker and retry logic.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// Dependencies supplies the concrete OVS backends injected into Module.
type Dependencies struct {
	Parser   FlowParser
	DB       DBClient
	OpenFlow OpenFlowClient
	Ctl      CtlClient
	Links    LinkOps
	Clock    Clock
}
