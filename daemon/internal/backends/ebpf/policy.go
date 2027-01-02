//go:build linux

package ebpf

import "goodkind.io/mwan/core/kernel/npt"

const (
	// HairpinMask selects the packet mark bits reserved for translated hairpin
	// traffic.
	HairpinMask = npt.HairpinMask
	// HairpinTag identifies translated hairpin traffic in the reserved mark bits.
	HairpinTag = npt.HairpinTag
	// MaxPairs limits prefix pairs in one interface policy.
	MaxPairs = npt.MaxPairs
)

// InterfacePolicy configures translation for one Linux interface.
type InterfacePolicy = npt.InterfacePolicy

// Direction selects the ingress or egress traffic-control hook.
type Direction = npt.Direction

const (
	// Ingress translates packets entering an interface.
	Ingress = npt.Ingress
	// Egress translates packets leaving an interface.
	Egress = npt.Egress
)

// AttachmentState reports the result for one interface and direction after
// Reconcile.
type AttachmentState = npt.AttachmentState
