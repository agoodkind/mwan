package interfaceintent

// CloneNativeBindings returns a shallow copy of connections with independent
// Link and Tunnel pointers for each element.
//
// Daemon subsystems call CloneNativeBindings before storing or mutating
// binding slices shared with the configuration loader. Scalar fields and
// inner slices are copied as-is, while non-nil Link and Tunnel structs are
// duplicated via Tunnel.Clone.
//
// For example, when reload updates tunnel TTL on a 6in4 interface he0, the
// active consumer keeps its previous Tunnel struct until reconciliation
// swaps in the cloned slice.
func CloneNativeBindings(connections []Connection) []Connection {
	cloned := append([]Connection(nil), connections...)
	for i := range cloned {
		if cloned[i].Link != nil {
			link := *cloned[i].Link
			link.Tunnel = link.Tunnel.Clone()
			cloned[i].Link = &link
		}
	}

	return cloned
}
