package bgpsession

const (
	singleHopPort = 3784
	multihopPort  = 4784
)

// BFDTransport returns the UDP port and hop mode for a provider session.
//
// GoBGP and the WAN firewall use the same port for each BFD session.
// RFC 5881 covers direct peers and RFC 5883 covers peers multiple hops away.
//
// Example:
//
//	Config{MultihopTTL: 2} -> (4784, true)
func (c Config) BFDTransport() (port uint16, multihop bool) {
	if c.MultihopTTL > 1 {
		return multihopPort, true
	}

	return singleHopPort, false
}
