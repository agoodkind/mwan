package controller

import "goodkind.io/mwan/daemon/connectionid"

// WANRef identifies one connection. Name is its provider display label.
// ID selects state, routing, translation, and health records.
type WANRef struct {
	ID    connectionid.ID
	Name  string
	Iface string
}

// Key resolves the stable map key used by health, routing, steering, and NPT
// modules to index per-connection state in wanstate.Store.
//
// When WANRef.ID is populated, Key returns its string form; otherwise Key
// falls back to WANRef.Name for legacy references.
//
// For example, for provider connection "att" on interface enatt0:
//
//	ID "att", Name "AT&T Fiber"  resolves to "att"
//	ID "", Name "att"            falls back to "att"
func (w WANRef) Key() string {
	if w.ID != "" {
		return w.ID.String()
	}

	return w.Name
}
