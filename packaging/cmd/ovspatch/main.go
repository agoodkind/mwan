// Command ovspatch guards OVS-DOCA Docker builds
// against silent upstream archive rebuilds, drifted
// patch files, and partial patch application.
//
// Example:
//
//	Docker runs `ovspatch apply -manifest
//	patches/manifest.json -source doca-openvswitch
//	-dir /build/openvswitch -archive /tmp/ovs.deb
//	-prepare-debian` before `dpkg-buildpackage`,
//	aborting the build if any digest or git tree
//	hash differs from the manifest.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/packaging/ovspatch"
)

func main() {
	slog.Info("starting ovspatch")
	os.Exit(ovspatch.Main(os.Args))
}
