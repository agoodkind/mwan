// Package stackspec defines install paths and package schema modules.
package stackspec

// MemberDir is the archive directory for Debian packages.
const MemberDir = "debs"

const (
	// Prefix uses /opt to avoid conflicts with distribution libraries and
	// administrator installations under /usr/local.
	Prefix = "/opt/mwan-wanconfig"
	// RousetteYangDir supplies package schemas required for rousette startup.
	// mwan does not embed these files.
	RousetteYangDir = Prefix + "/share/yang/modules/rousette"

	yangRevisionSeparator = "@"
	yangFileSuffix        = ".yang"
)

// YangModule records a required package schema revision and the features
// to enable in sysrepo.
type YangModule struct {
	Dir      string
	Name     string
	Revision string
	Features []string
}

// File formats the YANG module filename expected under the stack directory.
//
// Installation scripts and verification checks call File to match the
// revisioned filename layout shipped inside Debian packages, combining
// Name, "@", Revision, and ".yang".
//
// Example:
//
//	Module ietf-restconf at revision 2017-01-26 maps to filename
//	ietf-restconf@2017-01-26.yang under /opt/mwan-wanconfig.
func (m YangModule) File() string {
	return m.Name + yangRevisionSeparator + m.Revision + yangFileSuffix
}

// Path returns the full filesystem path for a package YANG module.
//
// Installation checks join Dir with the revisioned filename from File so
// callers locate the exact file installed by the Debian package.
//
// Example:
//
//	Module ietf-restconf at revision 2017-01-26 resolves to
//	/opt/mwan-wanconfig/share/yang/modules/rousette/ietf-restconf@2017-01-26.yang.
func (m YangModule) Path() string {
	return m.Dir + "/" + m.File()
}

// RousetteYangModules returns the package YANG modules required by rousette.
//
// The list excludes iana-if-type because mwan embeds that module.
// Installation enables zero optional features for these modules.
//
// Example:
//
//	The stack installer installs ietf-restconf and ietf-yang-patch from
//	RousetteYangDir before starting the rousette RESTCONF server.
func RousetteYangModules() []YangModule {
	return []YangModule{
		{Dir: RousetteYangDir, Name: "ietf-restconf", Revision: "2017-01-26", Features: []string{}},
		{
			Dir:      RousetteYangDir,
			Name:     "ietf-restconf-monitoring",
			Revision: "2017-01-26",
			Features: []string{},
		},
		{
			Dir:      RousetteYangDir,
			Name:     "ietf-yang-patch",
			Revision: "2017-02-22",
			Features: []string{},
		},
		{
			Dir:      RousetteYangDir,
			Name:     "ietf-subscribed-notifications",
			Revision: "2019-09-09",
			Features: []string{},
		},
		{
			Dir:      RousetteYangDir,
			Name:     "ietf-restconf-subscribed-notifications",
			Revision: "2019-11-17",
			Features: []string{},
		},
	}
}
