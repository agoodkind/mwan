// Package install embeds the static systemd units, sysctl configuration,
// NetworkManager drop-ins, and sysrepo NACM policy used to provision an
// MWAN gateway host.
//
// The package has zero external dependencies and compiles without cgo so
// installers, OpenTofu providers, and systemd integration suites can import
// one authoritative host provisioning specification without module cycles.
package install

import (
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed mwan-daemon.service mwan-link-setup.service mwan-monitoring.service
//go:embed mwan-monitoring-summary.service mwan-monitoring-summary.timer
//go:embed rousette.service nghttpx-wanconfig.service
//go:embed 99-quiet-console.conf 41-mwan-sf.conf nacm-anonymous.xml
var unitFS embed.FS

const (
	// BinaryPath is the host filesystem path where the unified gateway
	// daemon binary is installed and invoked by embedded systemd units.
	BinaryPath = "/usr/local/bin/mwan-daemon"

	// MonitoringBinaryPath is the host filesystem path where the
	// multi-WAN monitoring agent binary is installed and invoked by
	// mwan-monitoring.service.
	MonitoringBinaryPath = "/usr/local/bin/mwan-monitoring"

	// SystemdUnitDir is the host directory where provisioning writes
	// systemd unit files so they take precedence over packaged units.
	SystemdUnitDir = "/etc/systemd/system"

	// SysctlDir is the host directory where provisioning writes kernel
	// tuning files read by systemd-sysctl.service during boot.
	SysctlDir = "/etc/sysctl.d"

	// NetworkManagerConfDir is the host directory where provisioning writes
	// NetworkManager drop-in files that exclude BlueField subfunctions from
	// NetworkManager control.
	NetworkManagerConfDir = "/etc/NetworkManager/conf.d"

	// NACMPolicyPath is the host destination path for writing the
	// anonymous RESTCONF access control XML file before sysrepo import.
	NACMPolicyPath = "/etc/sysrepo-nacm-anonymous.xml"

	// NACMModule is the YANG module name targeted when importing the
	// anonymous RESTCONF policy into sysrepo datastores.
	NACMModule = "ietf-netconf-acm"

	// FileMode is the POSIX permission bitmask applied when installing
	// embedded unit, sysctl, and policy files onto a host filesystem.
	FileMode fs.FileMode = 0o644

	nacmPolicyName    = "nacm-anonymous.xml"
	unitSuffix        = ".service"
	timerSuffix       = ".timer"
	dropInDirSuffix   = ".d"
	instanceSeparator = "@"
	oneshotType       = "Type=oneshot"
	remainAfterExit   = "RemainAfterExit=yes"
)

// Role identifies a host provisioning profile that selects which embedded
// files, systemd services, and sysrepo imports apply to a target machine.
type Role string

const (
	// RoleWAN selects the full WAN gateway profile containing the unified
	// daemon, early-boot link setup, RESTCONF stack, sysctl tuning, and
	// sysrepo NACM schema imports.
	RoleWAN Role = "wan"
)

// File pairs an embedded asset name inside unitFS with the absolute target
// path where host provisioning writes that file.
type File struct {
	// Embedded is the filename stored in unitFS and accepted by Read.
	Embedded string

	// Dest is the absolute destination path on the target host filesystem.
	Dest string
}

// NotOwnedUnit associates an existing operating system service with the
// installed configuration files that the service reads.
type NotOwnedUnit struct {
	// Name is the concrete systemd unit name managed by the base OS.
	Name string

	// Files lists absolute host paths installed by this package that the
	// system unit reads when reloaded or restarted.
	Files []string
}

// Spec describes the complete host provisioning contract for one Role,
// including ordered file writes, systemd units to enable, sysrepo schema
// requirements, and base OS units affected by installed configuration files.
type Spec struct {
	// Files lists every embedded asset to write in installation order.
	Files []File

	// Enable lists concrete systemd unit names that provisioning enables
	// and starts for the role.
	Enable []string

	// Schema reports whether provisioning installs YANG modules and imports
	// the NACM policy into sysrepo datastores after placing unit files.
	Schema bool

	// NotOwned lists base OS units that consume installed configuration
	// files; provisioning does not enable them, while Units reports them
	// so callers can trigger reloads or verify active state.
	NotOwned []NotOwnedUnit
}

// Datastore names a sysrepo configuration datastore targeted by a module
// import operation.
type Datastore string

const (
	// DatastoreStartup identifies the persistent sysrepo datastore loaded
	// into the running datastore when sysrepo initializes.
	DatastoreStartup Datastore = "startup"

	// DatastoreRunning identifies the live sysrepo configuration datastore
	// currently served to subscribers and RESTCONF clients.
	DatastoreRunning Datastore = "running"
)

// SysrepoImport represents a full module configuration payload destined for
// one sysrepo datastore during host provisioning.
type SysrepoImport struct {
	// Datastore selects whether the payload replaces startup or running
	// configuration in sysrepo.
	Datastore Datastore

	// Module is the YANG module name whose configuration is replaced.
	Module string

	// Content holds the raw XML configuration document to import.
	Content []byte
}

// Unit describes the expected systemd state and backing configuration files
// for one service included in a role Spec.
type Unit struct {
	// Name is the concrete systemd unit name on the host.
	Name string

	// Enabled reports whether the unit is expected to be enabled at boot.
	Enabled bool

	// Active reports whether the unit is expected to remain active after
	// start; oneshot units without RemainAfterExit=yes report false.
	Active bool

	// Files lists the absolute host paths of the unit file, any matching
	// drop-in files, or configuration files owned by a NotOwnedUnit.
	Files []string
}

func unitFile(name string) File {
	return File{
		Embedded: name,
		Dest:     filepath.Join(SystemdUnitDir, name),
	}
}

func specs() map[Role]Spec {
	return map[Role]Spec{
		RoleWAN: {
			Files: []File{
				unitFile("mwan-daemon.service"),
				unitFile("mwan-link-setup.service"),
				unitFile("mwan-monitoring.service"),
				unitFile("mwan-monitoring-summary.service"),
				unitFile("mwan-monitoring-summary.timer"),
				unitFile("rousette.service"),
				unitFile("nghttpx-wanconfig.service"),
				{
					Embedded: "99-quiet-console.conf",
					Dest:     filepath.Join(SysctlDir, "99-quiet-console.conf"),
				},
				{
					Embedded: "41-mwan-sf.conf",
					Dest:     filepath.Join(NetworkManagerConfDir, "41-mwan-sf.conf"),
				},
			},
			Enable: []string{
				"mwan-daemon.service",
				"mwan-link-setup.service",
				"mwan-monitoring.service",
				"mwan-monitoring-summary.timer",
				"rousette.service",
				"nghttpx-wanconfig.service",
			},
			Schema: true,
			NotOwned: []NotOwnedUnit{
				{
					Name:  "systemd-sysctl.service",
					Files: []string{filepath.Join(SysctlDir, "99-quiet-console.conf")},
				},
			},
		},
	}
}

// For looks up the host provisioning Spec for role.
//
// It returns the matching Spec and true when role is defined, or a zero
// Spec and false when role is unknown. It does not perform I/O or mutate
// shared state.
//
// Example:
//
//	Input: role "wan".
//	Output: Spec enabling mwan-daemon.service, mwan-link-setup.service,
//	mwan-monitoring.service, rousette.service, and
//	nghttpx-wanconfig.service, plus 99-quiet-console.conf and
//	41-mwan-sf.conf.
func For(role Role) (Spec, bool) {
	spec, known := specs()[role]

	return spec, known
}

// Roles returns every supported provisioning Role in lexicographical order.
//
// Callers receive a newly allocated slice on each invocation so modifying
// the returned slice does not affect subsequent calls.
//
// Example:
//
//	Current builds return a slice containing only "wan".
func Roles() []Role {
	all := specs()

	roles := make([]Role, 0, len(all))
	for role := range all {
		roles = append(roles, role)
	}

	slices.Sort(roles)

	return roles
}

// Read returns the raw bytes of the embedded asset identified by embedded.
//
// Read loads the file from unitFS. When the asset does not exist in unitFS,
// Read logs a warning through slog and returns an error wrapping
// [fs.ErrNotExist].
//
// Example:
//
//	Input: "mwan-daemon.service" returns the unit file bytes from unitFS.
//	Input: "missing.service" returns an error wrapping fs.ErrNotExist.
func Read(embedded string) ([]byte, error) {
	content, err := unitFS.ReadFile(embedded)
	if err != nil {
		slog.Warn("install: read embedded file failed", "name", embedded, "err", err)

		return nil, fmt.Errorf("read embedded file %s: %w", embedded, err)
	}

	return content, nil
}

// NACMPolicy returns the embedded anonymous RESTCONF access control XML.
//
// It delegates to Read for nacm-anonymous.xml and returns any underlying
// embedded filesystem error.
//
// Example:
//
//	Gateway setup imports nacm-anonymous.xml into sysrepo so
//	rousette.service serves read-only RESTCONF queries without authentication.
func NACMPolicy() ([]byte, error) {
	return Read(nacmPolicyName)
}

// SysrepoImports builds the ordered sysrepo datastore imports for s.
//
// When s.Schema is false, SysrepoImports returns nil. When s.Schema is true,
// it attaches policy to NACMModule and returns DatastoreStartup before
// DatastoreRunning so persistent state updates before live configuration.
//
// Example:
//
//	Input: role "wan".
//	Output: startup import followed by running import for ietf-netconf-acm.
func (s Spec) SysrepoImports(policy []byte) []SysrepoImport {
	if !s.Schema {
		return nil
	}

	datastores := []Datastore{DatastoreStartup, DatastoreRunning}
	imports := make([]SysrepoImport, 0, len(datastores))

	for _, datastore := range datastores {
		imports = append(
			imports,
			SysrepoImport{
				Datastore: datastore,
				Module:    NACMModule,
				Content:   policy,
			},
		)
	}

	return imports
}

// Units derives the expected systemd Unit list for s.
//
// Units inspects every entry in s.Enable followed by every entry in
// s.NotOwned. For each enabled unit, it reads the embedded unit file to
// determine whether a oneshot service exits after running and sets Active
// accordingly. It returns an error if any referenced embedded unit file
// cannot be read.
//
// Example:
//
//	Input: role "wan".
//	Output: mwan-daemon.service as active and mwan-link-setup.service with
//	its oneshot exit state.
func (s Spec) Units() ([]Unit, error) {
	units := make([]Unit, 0, len(s.Enable)+len(s.NotOwned))
	for _, name := range s.Enable {
		unit, err := s.unitFor(name)
		if err != nil {
			return nil, err
		}

		units = append(units, unit)
	}

	for _, notOwned := range s.NotOwned {
		units = append(
			units,
			Unit{
				Name:    notOwned.Name,
				Enabled: true,
				Active:  true,
				Files:   notOwned.Files,
			},
		)
	}

	return units, nil
}

func (s Spec) unitFor(name string) (Unit, error) {
	names := []string{name}
	if before, after, found := strings.Cut(name, instanceSeparator); found &&
		strings.HasSuffix(after, unitSuffix) {
		names = append(names, before+instanceSeparator+unitSuffix)
	}

	if stem, found := strings.CutSuffix(name, timerSuffix); found {
		names = append(names, stem+unitSuffix)
	}

	unit := Unit{
		Name:    name,
		Enabled: true,
		Active:  true,
		Files:   []string{},
	}

	for _, file := range s.Files {
		for _, candidate := range names {
			isUnitFile := file.Dest == filepath.Join(SystemdUnitDir, candidate)
			isDropIn := filepath.Dir(file.Dest) == filepath.Join(
				SystemdUnitDir,
				candidate+dropInDirSuffix,
			)
			if !isUnitFile && !isDropIn {
				continue
			}

			unit.Files = append(unit.Files, file.Dest)
			if !isUnitFile || candidate != name {
				continue
			}

			content, err := Read(file.Embedded)
			if err != nil {
				return Unit{}, err
			}

			unit.Active = !exitsAfterRun(string(content))
		}
	}

	return unit, nil
}

func exitsAfterRun(unitFile string) bool {
	oneshot := false
	remains := false

	for line := range strings.SplitSeq(unitFile, "\n") {
		switch strings.TrimSpace(line) {
		case oneshotType:
			oneshot = true
		case remainAfterExit:
			remains = true
		}
	}

	return oneshot && !remains
}
