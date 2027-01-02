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

	execrunner "goodkind.io/mwan/packaging/internal/exec"
	osfs "goodkind.io/mwan/packaging/internal/fs"
	"goodkind.io/mwan/packaging/ovspatch"
)

func main() {
	slog.Info("starting ovspatch")
	runner := execrunner.NewRunner()
	filesystem := osfs.New()
	os.Exit(ovspatch.MainWithDeps(os.Args, runner, filesystem))
}
