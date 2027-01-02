// Package connectionid defines stable identities for configured connections.
package connectionid

// ID identifies one configured connection independently of its provider label.
type ID string

// String returns the identity used in persisted state and runtime maps.
//
// Runtime caches, health records, and log entries call String to serialize
// a typed connection identifier without losing its canonical value.
//
// Example:
//
//	Connection ID "isp1" formats as "isp1" when written into the health
//	state file on disk.
func (id ID) String() string { return string(id) }

// Resolve selects the stable connection identifier used across runtime maps
// and persisted state files when the daemon loads a network document.
//
// Resolution checks the explicit connection ID first, then the provider
// label, and finally the interface name so configurations without an
// explicit connection-id retain their existing identifiers.
//
// Example:
//
//	Interface enwan0 with provider label "isp1" and no explicit
//	connection-id resolves to "isp1". Interface enlan0 with neither
//	resolves to "enlan0".
func Resolve(explicit string, provider string, iface string) ID {
	if explicit != "" {
		return ID(explicit)
	}

	if provider != "" {
		return ID(provider)
	}

	return ID(iface)
}
