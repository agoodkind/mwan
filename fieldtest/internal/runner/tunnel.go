package runner

// TunnelMonitor uses one gateway connection
// for the duration of a tunnel outage. For
// example, the host checks for a cached ARP
// drop and then watches the peer recover.
type TunnelMonitor interface {
	StoppedSince() (string, error)
	Neighbors() (string, error)
	FlushNeighbors() error
	WaitForSweep() error
	Flows() (string, error)
}
