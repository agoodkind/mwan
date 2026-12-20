// Package connectionid defines stable identities for configured connections.
package connectionid

// ID identifies one configured connection independently of its provider label.
type ID string

// String returns the identity used in persisted state and runtime maps.
func (id ID) String() string { return string(id) }

// Resolve selects the stable connection identifier used across runtime maps
// and persisted state files when the daemon loads a network document.
//
// Resolution checks the explicit connection ID first, then the provider
// label, and finally the interface name so configurations without an
// explicit connection-id retain their existing identifiers.
//
// For example, an interface enatt0 with provider label "att" and no explicit
// connection-id resolves to "att"; an interface enlan0 with neither resolves
// to "enlan0".
func Resolve(explicit string, provider string, iface string) ID {
	if explicit != "" {
		return ID(explicit)
	}

	if provider != "" {
		return ID(provider)
	}

	return ID(iface)
}
