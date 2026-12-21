package runtime

import (
	"fmt"
	"io"

	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/version"
)

const sysrepoVersionUnavailable = "unavailable"

func runVersion(output io.Writer) int {
	fmt.Fprintf(
		output,
		"version=%s %s libsysrepo=%s\n",
		version.BuildVersion(),
		version.BuildVersionString(),
		linkedSysrepoVersion(),
	)

	return 0
}

func linkedSysrepoVersion() string {
	sysrepoVersion, err := yangpub.SysrepoVersion()
	if err != nil {
		return sysrepoVersionUnavailable
	}

	return sysrepoVersion
}
