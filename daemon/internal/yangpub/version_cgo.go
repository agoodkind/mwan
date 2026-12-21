package yangpub

// No #cgo directive here: publisher_cgo.go supplies the package's sysrepo and
// libyang flags. A second sysrepo entry would place -lsysrepo after -lyang on
// the static link line and leave libsysrepo.a's libyang references unresolved.

/*
#include <sysrepo/version.h>

static const char *yangpub_sysrepo_version(void) { return SR_VERSION; }
*/
import "C"

// SysrepoVersion returns the compiled libsysrepo header version string.
//
// The version CLI subcommand calls SysrepoVersion because mwan-daemon links
// libsysrepo statically and sysrepo provides no runtime version API. Reading
// SR_VERSION opens no sysrepo connection.
//
// Example:
//
//	Running mwan-daemon version prints the libsysrepo header version string
//	compiled into the static daemon binary.
func SysrepoVersion() (string, error) {
	return C.GoString(C.yangpub_sysrepo_version()), nil
}
