// Package sysinfo collects software and firmware component versions for
// GetSystemInfo responses without coupling parsing logic to host OS calls.
package sysinfo

import (
	"context"
	"sort"
	"strings"
)

const (
	osReleasePath     = "/etc/os-release"
	kernelReleasePath = "/proc/sys/kernel/osrelease"
	mlnxReleasePath   = "/etc/mlnx-release"
	dpkgStatusPath    = "/var/lib/dpkg/status"
	ibFwVerGlob       = "/sys/class/infiniband/*/fw_ver"
	ovsVswitchdBin    = "ovs-vswitchd"
	ovsVersionFlag    = "--version"

	pkgBFRelease       = "bf-release"
	pkgDOCASDKCommon   = "doca-sdk-common"
	pkgMLNXOFEDModules = "mlnx-ofed-kernel-modules"
	pkgDOCAOVSSwitch   = "doca-openvswitch-switch"
	pkgOVSSwitch       = "openvswitch-switch"

	prettyNamePrefix = "PRETTY_NAME="
	dpkgPkgPrefix    = "Package: "
	dpkgStatusPrefix = "Status: "
	dpkgVerPrefix    = "Version: "
	dpkgInstalledTag = "install ok installed"
	ovsReleasePrefix = "RELEASE "
	ovsDPDKPrefix    = "DPDK "

	componentListCapacity = 10
)

// Component describes one installed software or firmware component.
type Component struct {
	Name        string
	Description string
	Version     string
}

// ProbePort supplies host file reads, globs, command execution, and daemon
// build metadata so component version parsing tests run in memory.
type ProbePort interface {
	ReadFile(path string) (string, error)
	Glob(pattern string) ([]string, error)
	RunCommand(ctx context.Context, name string, args ...string) (string, error)
	DaemonVersion() string
}

// CollectComponents gathers installed OS, kernel, BlueField, DOCA, OFED,
// DPDK, Open vSwitch, mwan-daemon, and NIC firmware versions from probe.
//
// Callstack: api > gRPC > GetSystemInfo > [sysinfo]
//
// Called by:
//
//	Server.GetSystemInfo (daemon_rpc.go)
//	TestCollectComponentsBlueField2 (components_test.go)
//	TestCollectComponentsGenericLinux (components_test.go)
//
// Calls:
//   - ProbePort.ReadFile (in probe)
//   - ProbePort.Glob (in probe)
//   - ProbePort.RunCommand (in probe)
//   - ProbePort.DaemonVersion (in probe)
//
// What it does:
//  1. Reads OS, kernel, BlueField release, dpkg status, and NIC firmware
//     files from probe.
//  2. Runs ovs-vswitchd --version to extract DPDK and upstream OVS release
//     metadata when Open vSwitch is installed.
//  3. Appends only components with non-empty versions so non-BlueField
//     hosts omit absent hardware layers.
//
// Example:
//
//	On a BlueField-2 card, CollectComponents returns OS, kernel, BlueField
//	bundle, DOCA SDK, OFED, DPDK, Open vSwitch package, upstream OVS base,
//	mwan-daemon, and NIC firmware rows.
func CollectComponents(ctx context.Context, probe ProbePort) []Component {
	if probe == nil {
		return nil
	}

	dpkgVersions := readDPKGVersions(probe)
	ovsRelease, dpdkVersion := readOVSVersionLines(ctx, probe)

	components := make([]Component, 0, componentListCapacity)
	appendIfPresent := func(name string, description string, version string) {
		trimmed := strings.TrimSpace(version)
		if trimmed == "" {
			return
		}

		components = append(
			components,
			Component{
				Name:        name,
				Description: description,
				Version:     trimmed,
			},
		)
	}

	appendIfPresent("Operating system", "Linux distribution on host", readOSPrettyName(probe))
	appendIfPresent(
		"Linux kernel",
		"Running Linux kernel",
		readTrimmedFile(probe, kernelReleasePath),
	)
	appendIfPresent(
		"BlueField bundle",
		"NVIDIA platform release (bf-release)",
		readBlueFieldBundle(probe, dpkgVersions),
	)
	appendIfPresent(
		"DOCA runtime and SDK",
		"NVIDIA hardware offload libraries",
		dpkgVersions[pkgDOCASDKCommon],
	)
	appendIfPresent(
		"Mellanox OFED drivers",
		"Kernel network drivers",
		dpkgVersions[pkgMLNXOFEDModules],
	)
	appendIfPresent("DPDK", "Userspace packet I/O library", dpdkVersion)
	appendIfPresent(
		"Open vSwitch package",
		"Installed Open vSwitch package",
		firstNonEmpty(dpkgVersions[pkgDOCAOVSSwitch], dpkgVersions[pkgOVSSwitch]),
	)
	appendIfPresent("Upstream Open vSwitch base", "Open vSwitch release tag", ovsRelease)
	appendIfPresent("mwan-daemon", "Gateway control daemon", probe.DaemonVersion())
	appendIfPresent("NIC firmware", "Active Mellanox NIC firmware", readNICFirmware(probe))

	return components
}

func readTrimmedFile(probe ProbePort, path string) string {
	raw, err := probe.ReadFile(path)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(raw)
}

func readOSPrettyName(probe ProbePort) string {
	raw, err := probe.ReadFile(osReleasePath)
	if err != nil {
		return ""
	}

	for line := range strings.SplitSeq(raw, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), prettyNamePrefix); ok {
			return strings.Trim(value, "\"'")
		}
	}

	return ""
}

func readBlueFieldBundle(probe ProbePort, dpkgVersions map[string]string) string {
	if bfVer := dpkgVersions[pkgBFRelease]; bfVer != "" {
		if mlnx := readTrimmedFile(probe, mlnxReleasePath); mlnx != "" {
			return bfVer + " (" + mlnx + ")"
		}

		return bfVer
	}

	return readTrimmedFile(probe, mlnxReleasePath)
}

func readDPKGVersions(probe ProbePort) map[string]string {
	raw, err := probe.ReadFile(dpkgStatusPath)
	if err != nil {
		return map[string]string{}
	}

	wanted := map[string]bool{
		pkgBFRelease:       true,
		pkgDOCASDKCommon:   true,
		pkgMLNXOFEDModules: true,
		pkgDOCAOVSSwitch:   true,
		pkgOVSSwitch:       true,
	}

	versions := make(map[string]string, len(wanted))

	for stanza := range strings.SplitSeq(raw, "\n\n") {
		var pkgName string
		var pkgStatus string
		var pkgVersion string

		for line := range strings.SplitSeq(stanza, "\n") {
			switch {
			case strings.HasPrefix(line, dpkgPkgPrefix):
				pkgName = strings.TrimSpace(strings.TrimPrefix(line, dpkgPkgPrefix))
			case strings.HasPrefix(line, dpkgStatusPrefix):
				pkgStatus = strings.TrimSpace(strings.TrimPrefix(line, dpkgStatusPrefix))
			case strings.HasPrefix(line, dpkgVerPrefix):
				pkgVersion = strings.TrimSpace(strings.TrimPrefix(line, dpkgVerPrefix))
			}
		}

		if wanted[pkgName] && pkgStatus == dpkgInstalledTag && pkgVersion != "" {
			versions[pkgName] = pkgVersion
		}
	}

	return versions
}

func readOVSVersionLines(ctx context.Context, probe ProbePort) (string, string) {
	out, err := probe.RunCommand(ctx, ovsVswitchdBin, ovsVersionFlag)
	if err != nil {
		return "", ""
	}

	var release string
	var dpdk string

	for line := range strings.SplitSeq(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, ovsReleasePrefix):
			release = strings.TrimSpace(strings.TrimPrefix(trimmed, ovsReleasePrefix))
		case strings.HasPrefix(trimmed, ovsDPDKPrefix):
			dpdk = strings.TrimSpace(strings.TrimPrefix(trimmed, ovsDPDKPrefix))
		}
	}

	return release, dpdk
}

func readNICFirmware(probe ProbePort) string {
	matches, err := probe.Glob(ibFwVerGlob)
	if err != nil || len(matches) == 0 {
		return ""
	}

	sort.Strings(matches)

	for _, path := range matches {
		if fw := readTrimmedFile(probe, path); fw != "" {
			return fw
		}
	}

	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}

	return ""
}
