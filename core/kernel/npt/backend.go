package npt

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/nptv6"
	"goodkind.io/mwan/core/wanstate"
)

const (
	// NATTableName identifies the IPv6 nftables table owned by the NPT module.
	NATTableName = "mwan_npt"
	// PostroutingChain is the ip6 nat postrouting chain owned by NPT.
	PostroutingChain = "postrouting"
	// PreroutingChain is the ip6 nat prerouting chain owned by NPT.
	PreroutingChain = "prerouting"

	// HairpinMask selects the packet mark bits reserved for translated hairpin
	// traffic.
	HairpinMask uint32 = 0xffff0000
	// HairpinTag identifies translated hairpin traffic in the reserved mark bits.
	HairpinTag uint32 = 0x4e500000
	// MaxPairs limits prefix pairs in one interface policy.
	MaxPairs = 64

	nftFamilyIPv6 uint8 = 10
)

var errBackendRequired = errors.New("npt: backend is required")

// InterfacePolicy configures eBPF NPTv6 translation for one interface.
type InterfacePolicy struct {
	IfIndex  int
	Internal bool
	Pairs    []nptv6.PrefixPair
}

// Direction selects the ingress or egress traffic-control hook.
type Direction string

const (
	// Ingress translates packets entering an interface.
	Ingress Direction = "ingress"
	// Egress translates packets leaving an interface.
	Egress Direction = "egress"
)

// AttachmentState reports the result for one interface and direction after
// Reconcile.
type AttachmentState struct {
	IfIndex   int
	Direction Direction
	Ready     bool
	Reason    string
}

// PrefixSource resolves delegated IPv6 prefixes for WAN interfaces.
type PrefixSource interface {
	Prefix(ctx context.Context, iface string) (netip.Prefix, bool, error)
}

// EbpfTranslator applies and verifies TC eBPF NPTv6 programs.
type EbpfTranslator interface {
	Reconcile(policies []InterfacePolicy) ([]AttachmentState, error)
	VerifyAddressRelease(
		indices []int,
		address netip.Addr,
		policies []InterfacePolicy,
	) error
	Close() error
}

// NATBackend supplies nftables and netlink operations for core/kernel/npt.
type NATBackend interface {
	ApplyNAT(ctx context.Context, log *slog.Logger, desired DesiredRules) error
	RenderTable(ctx context.Context, log *slog.Logger) (RenderedTable, error)
	VerifyNFTEdgeUnused(ctx context.Context, record controller.NPTEdgeRecord) error
	IPv4TranslationReadiness(
		ctx context.Context,
		wan WAN,
		internal netip.Prefix,
	) wanstate.FamilyTranslation
	LinkIndexByName(name string) (int, error)
	LinkMatchesIdentity(index int, name string, identity string) (bool, error)
	ListAddrs(
		ctx context.Context,
		log *slog.Logger,
		iface string,
	) ([]netstate.CurrentAddr, error)
}

// Backend supplies eBPF, nftables, netlink, and prefix-delegation
// operations for core/kernel/npt.
type Backend struct {
	NATBackend

	NewPrefixSource func(
		connections func() []interfaceintent.Connection,
		delegations *netstate.DHCPv6PDStore,
		log *slog.Logger,
	) PrefixSource
	OpenTranslator func() (EbpfTranslator, error)
}
