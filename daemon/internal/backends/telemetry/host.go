// Package telemetry implements host, DPDK, DOCA telemetry HTTP, OTLP, and
// Prometheus collectors and exporters for core/cardmetrics.
package telemetry

// Linux procfs, sysfs hwmon, and systemd D-Bus readers gather Arm per-core
// CPU jiffies, card chip temperature, hugepages, ovs-vswitchd PID/uptime/
// restarts, and ct_clean thread CPU ticks without running external tools.
//
// Example:
//
//	Input:  /proc/stat, /sys/class/hwmon, /proc/meminfo, and ovs-vswitchd.service
//	Output: HostMetrics with per-core ticks, temperature in millicelsius, and OVS PID

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"

	"goodkind.io/mwan/core/cardmetrics"
)

const (
	defaultProcStatPath    = "/proc/stat"
	defaultProcMeminfoPath = "/proc/meminfo"
	defaultProcRoot        = "/proc"
	defaultHwmonRoot       = "/sys/class/hwmon"
	defaultOVSPIDFile      = "/run/openvswitch/ovs-vswitchd.pid"
	ovsSystemdUnit         = "ovs-vswitchd.service"
	linuxClockTicksPerSec  = 100
	procStatMinCPUFields   = 5
	procStatIdleIndex      = 4
	procStatIOWaitIndex    = 5
	procPIDStatMinFields   = 20
	procPIDUTimeIndex      = 11
	procPIDSTimeIndex      = 12
	procPIDStartTimeIndex  = 19
	decimalBase            = 10
	bitSize32              = 32
	bitSize64              = 64
)

type meminfoKey string

const (
	meminfoMemTotal       meminfoKey = "MemTotal"
	meminfoMemAvailable   meminfoKey = "MemAvailable"
	meminfoHugePagesTotal meminfoKey = "HugePages_Total"
	meminfoHugePagesFree  meminfoKey = "HugePages_Free"
	meminfoHugePagesRsvd  meminfoKey = "HugePages_Rsvd"
	meminfoHugePageSize   meminfoKey = "Hugepagesize"
)

// HostAdapter implements cardmetrics.HostSource using native Linux readers.
type HostAdapter struct{}

// NewHost constructs a Linux host telemetry HostSource adapter.
//
// Example:
//
//	Input:  none
//	Output: ready *HostAdapter implementing cardmetrics.HostSource
func NewHost() *HostAdapter {
	return &HostAdapter{}
}

// CollectHost gathers port, chip, DPDK, and host CPU or thermal metrics.
//
// Example:
//
//	Input:  HostCollectorConfig for ports p0 and p1
//	Output: HostSample containing collected port and host counters
func (*HostAdapter) CollectHost(
	ctx context.Context,
	cfg cardmetrics.HostCollectorConfig,
) cardmetrics.HostSample {
	return CollectHost(ctx, cfg)
}

// CollectHost gathers native Linux ethtool, devlink, optional DPDK telemetry,
// and procfs/sysfs/systemd host metrics without invoking external commands.
//
// Each unavailable source appends a warning instead of aborting collection so
// remaining card counters still publish on every interval.
//
// Example:
//
//	Input:  HostCollectorConfig with ports p0, p1 and local interface en3f1pf1sf0
//	Output: HostSample with port stats, chip OOB, firmware versions, CPU, and temp
func CollectHost(ctx context.Context, cfg cardmetrics.HostCollectorConfig) cardmetrics.HostSample {
	var sample cardmetrics.HostSample

	targets := buildHostTargets(cfg.Ports, cfg.LocalInterfaces)
	ports, chips, ethtoolWarnings := CollectEthtool(ctx, targets)
	sample.Ports = ports
	sample.Chips = chips
	sample.Warnings = append(sample.Warnings, ethtoolWarnings...)

	devlinkWarnings := enrichDevlinkChips(ctx, sample.Chips)
	sample.Warnings = append(sample.Warnings, devlinkWarnings...)

	if cfg.DPDKTelemetrySocket != "" {
		dpdkSample, err := ReadDPDKTelemetry(ctx, cfg.DPDKTelemetrySocket)
		if err != nil {
			sample.Warnings = append(sample.Warnings, "dpdk telemetry: "+err.Error())
		} else if dpdkSample != nil {
			sample.DPDK = dpdkSample
			mergeDPDKIntoHost(dpdkSample, sample.Ports, sample.Chips)
		}
	}

	hostMetrics, hostWarnings := collectHostHealth(ctx, cfg.HwmonTempPath)
	sample.Host = hostMetrics
	sample.Warnings = append(sample.Warnings, hostWarnings...)

	return sample
}

func buildHostTargets(
	ports []cardmetrics.HostPortTarget,
	localInterfaces []string,
) []cardmetrics.HostPortTarget {
	seen := make(map[string]bool, len(ports)+len(localInterfaces))
	targets := make([]cardmetrics.HostPortTarget, 0, len(ports)+len(localInterfaces))

	for _, port := range ports {
		if port.Name == "" || seen[port.Name] {
			continue
		}

		seen[port.Name] = true
		targets = append(targets, port)
	}

	for _, iface := range localInterfaces {
		name := strings.TrimSpace(iface)
		if name == "" || seen[name] {
			continue
		}

		seen[name] = true
		var target cardmetrics.HostPortTarget
		target.Name = name
		target.Kind = "local"
		targets = append(targets, target)
	}

	return targets
}

func mergeDPDKIntoHost(
	dpdk *cardmetrics.DPDKMetrics,
	ports []cardmetrics.PortMetrics,
	chips []cardmetrics.ChipMetrics,
) {
	if dpdk == nil {
		return
	}

	var totalHairpin uint64
	var hasHairpin bool

	for _, dpPort := range dpdk.Ports {
		if dpPort.HairpinOutOfBuffer > 0 {
			totalHairpin += dpPort.HairpinOutOfBuffer
			hasHairpin = true
		}

		for idx := range ports {
			if ports[idx].Name == dpPort.Name ||
				(ports[idx].PCIAddress != "" &&
					strings.Contains(strings.ToLower(dpPort.Name), ports[idx].PCIAddress)) {
				if dpPort.MTU > 0 {
					ports[idx].DPDKMTU = new(dpPort.MTU)
				}
			}
		}
	}

	if hasHairpin && len(chips) > 0 {
		chips[0].HairpinOutOfBuffer = totalHairpin
		chips[0].HasHairpinOutOfBuf = true
	}

	comparePort := func(left, right cardmetrics.DPDKPortMetric) int {
		return left.PortID - right.PortID
	}
	slices.SortFunc(dpdk.Ports, comparePort)
}

func collectHostHealth(
	ctx context.Context,
	configuredTempPath string,
) (*cardmetrics.HostMetrics, []string) {
	var metrics cardmetrics.HostMetrics
	var warnings []string

	if raw, err := os.ReadFile(defaultProcStatPath); err == nil {
		metrics.CPUCores = ParseProcStat(string(raw))
	} else {
		warnings = append(warnings, "proc stat: "+err.Error())
	}

	tempPath := configuredTempPath
	if tempPath == "" {
		tempPath = discoverHwmonTempPath(defaultHwmonRoot)
	}

	if tempPath != "" {
		if temp, err := ReadHwmonTempFile(tempPath); err == nil {
			metrics.TemperatureMillicelsius = new(temp)
			metrics.TemperatureSource = tempPath
		} else {
			warnings = append(warnings, fmt.Sprintf("hwmon temp %s: %v", tempPath, err))
		}
	}

	if raw, err := os.ReadFile(defaultProcMeminfoPath); err == nil {
		mem := ParseProcMeminfo(string(raw))
		metrics.MemoryTotalBytes = mem.MemoryTotalBytes
		metrics.MemoryUsedBytes = mem.MemoryUsedBytes
		metrics.HugePagesTotal = mem.HugePagesTotal
		metrics.HugePagesFree = mem.HugePagesFree
		metrics.HugePagesReserved = mem.HugePagesReserved
		metrics.HugePageSizeKiB = mem.HugePageSizeKiB
	}

	pid, restarts, err := queryOVSUnitSystemd(ctx)
	if err == nil {
		metrics.OVSPID = pid
		metrics.OVSRestarts = restarts
		if pid > 0 {
			metrics.OVSStartAttempts = restarts + 1
		} else {
			metrics.OVSStartAttempts = restarts
		}
	} else if filePID, pidErr := readPIDFile(defaultOVSPIDFile); pidErr == nil {
		metrics.OVSPID = filePID
	}

	if metrics.OVSPID > 0 {
		uptime, ctTicks := ReadOVSProcessStats(defaultProcRoot, metrics.OVSPID)
		metrics.OVSUptimeSeconds = uptime
		metrics.CTCleanCPUTicks = ctTicks
	}

	return &metrics, warnings
}

// ParseProcStat parses per-core cpuN rows from Linux /proc/stat text into
// total and idle jiffies per core.
//
// Example:
//
//	Input:  "cpu0 100 0 20 880 0 0 0 0\n"
//	Output: one CoreCPUMetric for cpu0 with TotalTicks 1000 and IdleTicks 880
func ParseProcStat(content string) []cardmetrics.CoreCPUMetric {
	var cores []cardmetrics.CoreCPUMetric

	for line := range strings.Lines(content) {
		fields := strings.Fields(line)
		if len(fields) < procStatMinCPUFields {
			continue
		}

		label := fields[0]
		if !strings.HasPrefix(label, "cpu") || label == "cpu" {
			continue
		}

		var total uint64
		var idle uint64

		for idx := 1; idx < len(fields); idx++ {
			val, err := strconv.ParseUint(fields[idx], decimalBase, bitSize64)
			if err != nil {
				continue
			}

			total += val
			if idx == procStatIdleIndex || idx == procStatIOWaitIndex {
				idle += val
			}
		}

		var core cardmetrics.CoreCPUMetric
		core.Core = label
		core.TotalTicks = total
		core.IdleTicks = idle
		cores = append(cores, core)
	}

	return cores
}

// ParseProcMeminfo extracts RAM (MemTotal and MemAvailable) and hugepage
// counters from /proc/meminfo text.
//
// Example:
//
//	Input:  "MemTotal: 16384000 kB\nMemAvailable: 12288000 kB\nHugePages_Total: 1024\n"
//	Output: ProcMeminfo with MemoryTotalBytes 16777216000, MemoryUsedBytes 4194304000, HugePagesTotal 1024
func ParseProcMeminfo(content string) cardmetrics.ProcMeminfo {
	var out cardmetrics.ProcMeminfo
	var memTotalKiB uint64
	var memAvailKiB uint64
	var hasMemAvail bool

	for line := range strings.Lines(content) {
		key, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}

		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}

		val, err := strconv.ParseUint(fields[0], decimalBase, bitSize64)
		if err != nil {
			continue
		}

		switch meminfoKey(strings.TrimSpace(key)) {
		case meminfoMemTotal:
			memTotalKiB = val
		case meminfoMemAvailable:
			memAvailKiB = val
			hasMemAvail = true
		case meminfoHugePagesTotal:
			out.HugePagesTotal = val
		case meminfoHugePagesFree:
			out.HugePagesFree = val
		case meminfoHugePagesRsvd:
			out.HugePagesReserved = val
		case meminfoHugePageSize:
			out.HugePageSizeKiB = val
		}
	}

	out.MemoryTotalBytes = memTotalKiB * bytesPerKiB
	if hasMemAvail && memTotalKiB >= memAvailKiB {
		out.MemoryUsedBytes = (memTotalKiB - memAvailKiB) * bytesPerKiB
	}

	return out
}

// ReadHwmonTempFile reads a Linux sysfs hwmon temperature file in millidegrees
// Celsius.
//
// Example:
//
//	Input:  file containing "54250\n"
//	Output: 54250 millidegrees Celsius
func ReadHwmonTempFile(path string) (int32, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("cardmetrics: read hwmon temp failed", "path", path, "err", err)

		return 0, fmt.Errorf("read hwmon temp %s: %w", path, err)
	}

	parsed, err := strconv.ParseInt(strings.TrimSpace(string(raw)), decimalBase, bitSize32)
	if err != nil {
		slog.Warn("cardmetrics: parse hwmon temp failed", "path", path, "err", err)

		return 0, fmt.Errorf("parse hwmon temp %s: %w", path, err)
	}

	return int32(parsed), nil
}

// ReadOVSProcessStats reads process uptime seconds and summed ct_clean thread
// CPU ticks for pid under procRoot.
//
// Example:
//
//	Input:  procRoot "/proc", pid 4120 with two ct_clean threads
//	Output: process uptime in seconds and summed user+system ticks across ct_clean threads
func ReadOVSProcessStats(procRoot string, pid uint32) (uint64, uint64) {
	pidStr := strconv.FormatUint(uint64(pid), decimalBase)
	uptime := readProcessUptimeSeconds(procRoot, pidStr)

	taskDir := filepath.Join(procRoot, pidStr, "task")
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return uptime, 0
	}

	var ctTicks uint64

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		commRaw, commErr := os.ReadFile(filepath.Join(taskDir, entry.Name(), "comm"))
		if commErr != nil {
			continue
		}

		if !strings.HasPrefix(strings.TrimSpace(string(commRaw)), "ct_clean") {
			continue
		}

		statRaw, statErr := os.ReadFile(filepath.Join(taskDir, entry.Name(), "stat"))
		if statErr != nil {
			continue
		}

		if utime, stime, _, ok := parseProcPIDStat(string(statRaw)); ok {
			ctTicks += utime + stime
		}
	}

	return uptime, ctTicks
}

func readProcessUptimeSeconds(procRoot, pidStr string) uint64 {
	sysUp, err := readSystemUptimeSeconds(filepath.Join(procRoot, "uptime"))
	if err != nil {
		return 0
	}

	raw, err := os.ReadFile(filepath.Join(procRoot, pidStr, "stat"))
	if err != nil {
		return 0
	}

	_, _, startTicks, ok := parseProcPIDStat(string(raw))
	if !ok {
		return 0
	}

	startSec := startTicks / linuxClockTicksPerSec
	if sysUp < startSec {
		return 0
	}

	return sysUp - startSec
}

func discoverHwmonTempPath(hwmonRoot string) string {
	entries, err := os.ReadDir(hwmonRoot)
	if err != nil {
		return ""
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	slices.Sort(names)

	var fallback string

	for _, dir := range names {
		base := filepath.Join(hwmonRoot, dir)
		tempFile := filepath.Join(base, "temp1_input")
		if _, err := os.Stat(tempFile); err != nil {
			continue
		}

		if fallback == "" {
			fallback = tempFile
		}

		nameRaw, err := os.ReadFile(filepath.Join(base, "name"))
		if err != nil {
			continue
		}

		sensorName := strings.ToLower(strings.TrimSpace(string(nameRaw)))
		if strings.Contains(sensorName, "mlx") || strings.Contains(sensorName, "bf") {
			return tempFile
		}
	}

	return fallback
}

func readPIDFile(path string) (uint32, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("cardmetrics: read PID file failed", "path", path, "err", err)

		return 0, fmt.Errorf("read PID file %s: %w", path, err)
	}

	parsed, err := strconv.ParseUint(strings.TrimSpace(string(raw)), decimalBase, bitSize32)
	if err != nil {
		slog.Warn("cardmetrics: parse PID file failed", "path", path, "err", err)

		return 0, fmt.Errorf("parse PID file %s: %w", path, err)
	}

	return uint32(parsed), nil
}

func readSystemUptimeSeconds(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("cardmetrics: read uptime failed", "path", path, "err", err)

		return 0, fmt.Errorf("read uptime %s: %w", path, err)
	}

	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, os.ErrInvalid
	}

	secStr, _, _ := strings.Cut(fields[0], ".")
	parsed, err := strconv.ParseUint(secStr, decimalBase, bitSize64)
	if err != nil {
		slog.Warn("cardmetrics: parse uptime failed", "path", path, "err", err)

		return 0, fmt.Errorf("parse uptime %s: %w", path, err)
	}

	return parsed, nil
}

func parseProcPIDStat(content string) (uint64, uint64, uint64, bool) {
	endComm := strings.LastIndexByte(content, ')')
	if endComm < 0 || endComm+2 >= len(content) {
		return 0, 0, 0, false
	}

	fields := strings.Fields(content[endComm+2:])
	if len(fields) <= procPIDStartTimeIndex || len(fields) < procPIDStatMinFields {
		return 0, 0, 0, false
	}

	utime, errU := strconv.ParseUint(fields[procPIDUTimeIndex], decimalBase, bitSize64)
	stime, errS := strconv.ParseUint(fields[procPIDSTimeIndex], decimalBase, bitSize64)
	start, errT := strconv.ParseUint(fields[procPIDStartTimeIndex], decimalBase, bitSize64)
	if errU != nil || errS != nil || errT != nil {
		return 0, 0, 0, false
	}

	return utime, stime, start, true
}

func queryOVSUnitSystemd(ctx context.Context) (uint32, uint64, error) {
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: connect system D-Bus failed", "err", err)

		return 0, 0, fmt.Errorf("connect system D-Bus: %w", err)
	}

	defer func() { _ = bus.Close() }()

	manager := bus.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1")
	var unitPath dbus.ObjectPath
	const getUnitMethod = "org.freedesktop.systemd1.Manager.GetUnit"
	call := manager.CallWithContext(ctx, getUnitMethod, dbus.FlagNoAutoStart, ovsSystemdUnit)
	if err := call.Store(&unitPath); err != nil {
		slog.WarnContext(ctx, "cardmetrics: query ovs-vswitchd unit failed", "err", err)

		return 0, 0, fmt.Errorf("query %s unit: %w", ovsSystemdUnit, err)
	}

	unit := bus.Object("org.freedesktop.systemd1", unitPath)
	var pid uint32
	if prop, err := unit.GetProperty("org.freedesktop.systemd1.Service.MainPID"); err == nil {
		if value, ok := prop.Value().(uint32); ok {
			pid = value
		}
	}

	var restarts uint64
	if prop, err := unit.GetProperty("org.freedesktop.systemd1.Service.NRestarts"); err == nil {
		if value, ok := prop.Value().(uint32); ok {
			restarts = uint64(value)
		}
	}

	return pid, restarts, nil
}
