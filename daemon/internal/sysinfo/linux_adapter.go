package sysinfo

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"goodkind.io/mwan/daemon/version"
)

const commandTimeout = 3 * time.Second

// LinuxProbe implements ProbePort against the local Linux host filesystem
// and installed binaries.
type LinuxProbe struct{}

// NewLinuxProbe returns a Linux host adapter for CollectComponents.
//
// Callstack: start > daemon > api > [sysinfo]
//
// Called by:
//
//	NewServer (daemon_rpc.go)
//
// What it does:
//  1. Returns a LinuxProbe that reads /etc, /proc, /sys, dpkg status,
//     ovs-vswitchd --version, and daemon build metadata.
//
// Example:
//
//	Server.GetSystemInfo uses LinuxProbe on a BlueField-2 card to report
//	installed OS, kernel, DOCA, OVS, and firmware versions.
func NewLinuxProbe() LinuxProbe {
	return LinuxProbe{}
}

// ReadFile reads the file at path as UTF-8 text.
//
// Callstack: api > sysinfo > [linux adapter]
//
// Called by:
//
//	CollectComponents (components.go)
//
// What it does:
//  1. Reads path from the local filesystem and returns its string contents.
//
// Example:
//
//	Reading /proc/sys/kernel/osrelease returns "6.8.0-1037-bluefield-64k\n".
func (LinuxProbe) ReadFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("sysinfo read file failed", "path", path, "err", err)

		return "", fmt.Errorf("read %s: %w", path, err)
	}

	return string(raw), nil
}

// Glob returns filesystem paths matching pattern.
//
// Callstack: api > sysinfo > [linux adapter]
//
// Called by:
//
//	CollectComponents (components.go)
//
// What it does:
//  1. Evaluates pattern against the local filesystem with [filepath.Glob].
//
// Example:
//
//	Globbing /sys/class/infiniband/*/fw_ver returns matching NIC firmware
//	sysfs paths.
func (LinuxProbe) Glob(pattern string) ([]string, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		slog.Warn("sysinfo glob failed", "pattern", pattern, "err", err)

		return nil, fmt.Errorf("glob %s: %w", pattern, err)
	}

	return matches, nil
}

// RunCommand executes name with args under a short deadline.
//
// Callstack: api > sysinfo > [linux adapter]
//
// Called by:
//
//	CollectComponents (components.go)
//
// What it does:
//  1. Bounds execution to commandTimeout so a wedged tool cannot stall
//     GetSystemInfo RPCs.
//
// Example:
//
//	Running ovs-vswitchd --version returns DPDK and OVS release lines.
func (LinuxProbe) RunCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	out, err := exec.CommandContext(cmdCtx, name, args...).Output()
	if err != nil {
		slog.WarnContext(ctx, "sysinfo command failed", "command", name, "err", err)

		return "", fmt.Errorf("run %s: %w", name, err)
	}

	return string(out), nil
}

// DaemonVersion returns the running mwan-daemon build fingerprint.
//
// Callstack: api > sysinfo > [linux adapter]
//
// Called by:
//
//	CollectComponents (components.go)
//
// Calls:
//   - version.BuildVersion (version.go)
//
// What it does:
//  1. Reads the link-stamped commit and binary hash from daemon/version.
//
// Example:
//
//	A release daemon reports "c5fd333+0123456789ab".
func (LinuxProbe) DaemonVersion() string {
	return version.BuildVersion()
}
