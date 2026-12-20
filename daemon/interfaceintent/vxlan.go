package interfaceintent

const (
	// TunnelProtocolVXLAN selects an Ethernet tunnel with a fixed IPv4 remote.
	TunnelProtocolVXLAN TunnelProtocol = "vxlan"
	// TunnelVXLANOverhead sums outer IPv4, UDP, VXLAN, and inner Ethernet.
	TunnelVXLANOverhead = 50
	// MaximumVXLANVNI bounds the network identifier to its 24-bit wire field.
	MaximumVXLANVNI = 16777215
)

// VXLAN specifies the UDP envelope and inclusive source-port range of one
// routed tunnel.
type VXLAN struct {
	VNI             uint32 `json:"vni"`
	SourcePortMin   uint16 `json:"source_port_min"`
	SourcePortMax   uint16 `json:"source_port_max"`
	DestinationPort uint16 `json:"destination_port"`
	TOS             uint8  `json:"tos"`
}

// Clone returns a copy of tunnel with independent TTL and VXLAN pointers.
//
// CloneNativeBindings calls Clone when copying Link structs so each
// configuration consumer can mutate tunnel settings without aliasing the
// caller's Tunnel. A nil receiver returns nil.
//
// For example, cloning a VXLAN tunnel carrying VNI 100 lets a reload change
// its outer TOS byte without modifying the active runtime copy.
func (tunnel *Tunnel) Clone() *Tunnel {
	if tunnel == nil {
		return nil
	}

	cloned := *tunnel
	if tunnel.TTL != nil {
		cloned.TTL = new(*tunnel.TTL)
	}

	if tunnel.VXLAN != nil {
		cloned.VXLAN = new(*tunnel.VXLAN)
	}

	return &cloned
}
