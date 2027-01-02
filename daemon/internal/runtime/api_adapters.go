package runtime

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	coreapi "goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/configmanifest"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	"goodkind.io/mwan/daemon/internal/sysinfo"
)

const (
	bytesPerKiB       = 1024
	loadAvgFieldCount = 3
	uptimePath        = "/proc/uptime"
	loadAvgPath       = "/proc/loadavg"
	meminfoPath       = "/proc/meminfo"
	statfsPath        = "/"
)

var (
	errUnexpectedUptimeFormat  = errors.New("unexpected /proc/uptime format")
	errUnexpectedLoadAvgFormat = errors.New("unexpected /proc/loadavg format")
	errParseMemTotal           = errors.New("parse MemTotal")
	errParseMemAvailable       = errors.New("parse MemAvailable")
	errMissingMeminfoFields    = errors.New("meminfo missing MemTotal or MemAvailable")
	errStatfsOverflow          = errors.New("statfs disk byte count overflows int64")
)

type statusReaderAdapter struct {
	store            *wanstate.Store
	forwardingStatus func() forwarding.FamilyStatus
	backend          dataplane.Dataplane
}

func (a statusReaderAdapter) Snapshot() (wanstate.Snapshot, bool) {
	if a.store == nil {
		return wanstate.New().Snapshot(), false
	}

	return a.store.Snapshot(), true
}

func (a statusReaderAdapter) ForwardingStatus() forwarding.FamilyStatus {
	if a.forwardingStatus == nil {
		return forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		}
	}

	return a.forwardingStatus()
}

func (a statusReaderAdapter) DataplaneName() string {
	if a.backend == nil {
		return ""
	}

	return a.backend.Name()
}

func (a statusReaderAdapter) SubscribeEvents() (<-chan wanstate.Event, func()) {
	if a.store == nil {
		return nil, func() {}
	}

	return a.store.SubscribeEvents()
}

type metricsReaderAdapter struct {
	configured func() bool
	store      *wanstate.Store
}

func (a metricsReaderAdapter) CardMetricsConfigured() bool {
	if a.configured == nil {
		return false
	}

	return a.configured()
}

func (a metricsReaderAdapter) CardMetricsSnapshot() *cardmetrics.Snapshot {
	if a.store == nil {
		return nil
	}

	snap := a.store.Snapshot()

	return snap.CardMetrics
}

type ruleInspectorAdapter struct {
	backend dataplane.Dataplane
}

func (a ruleInspectorAdapter) ReadRules(
	ctx context.Context,
) (bool, string, []dataplane.Rule, error) {
	inspector, ok := a.backend.(dataplane.RuleInspector)
	if !ok {
		return false, "", nil, nil
	}

	configured, bridge, rules, err := inspector.ReadRules(ctx)
	if err != nil {
		slog.WarnContext(ctx, "read dataplane rules failed", "err", err)

		return configured, bridge, rules, fmt.Errorf("read dataplane rules: %w", err)
	}

	return configured, bridge, rules, nil
}

type pingerAdapter struct{}

func (pingerAdapter) Ping(
	ctx context.Context,
	req coreapi.PingRequest,
) (coreapi.PingResult, error) {
	result, err := runICMPPing(
		ctx,
		pingParams{
			target:        req.Target,
			count:         req.Count,
			timeout:       req.Timeout,
			bindInterface: req.BindInterface,
		},
	)
	if err != nil {
		return coreapi.PingResult{Success: false, PacketsReceived: 0}, err
	}

	return coreapi.PingResult{
		Success:         result.packetsReceived > 0,
		PacketsReceived: result.packetsReceived,
	}, nil
}

type configManifestReaderAdapter struct {
	configPath        string
	networkPath       string
	loadedNetworkHash func() string
}

func (a configManifestReaderAdapter) ReadConfigState(context.Context) coreapi.ConfigState {
	state := configmanifest.Read(a.configPath, a.networkPath, fsbackend.NewOS())
	loadedHash := ""
	if a.loadedNetworkHash != nil {
		loadedHash = a.loadedNetworkHash()
	}

	return coreapi.ConfigState{
		ConfigHash:        state.ConfigHash,
		ConfigManifest:    state.ConfigManifest,
		LastChangeEpoch:   time.Now().Unix(),
		LoadedNetworkHash: loadedHash,
	}
}

type systemInfoReaderAdapter struct {
	probe sysinfo.ProbePort
}

func (a systemInfoReaderAdapter) ReadSystemInfo(ctx context.Context) (coreapi.SystemInfo, error) {
	host, err := os.Hostname()
	if err != nil {
		slog.WarnContext(ctx, "read hostname failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("hostname: %w", err)
	}

	uptimeSec, err := readUptimeSecondsFrom(uptimePath)
	if err != nil {
		slog.WarnContext(ctx, "read uptime failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("uptime: %w", err)
	}

	loadAvg, err := readLoadAverageFrom(loadAvgPath)
	if err != nil {
		slog.WarnContext(ctx, "read loadavg failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("loadavg: %w", err)
	}

	memTotal, memAvail, err := readMeminfoKBFrom(meminfoPath)
	if err != nil {
		slog.WarnContext(ctx, "read meminfo failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("meminfo: %w", err)
	}

	memTotalBytes := memTotal * bytesPerKiB
	memAvailBytes := memAvail * bytesPerKiB
	memUsedBytes := memTotalBytes - memAvailBytes

	diskTotal, diskAvail, err := statfsDiskBytes(statfsPath)
	if err != nil {
		slog.WarnContext(ctx, "read disk usage failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("disk: %w", err)
	}

	collected := sysinfo.CollectComponents(ctx, a.probe)

	components := make([]coreapi.ComponentVersion, 0, len(collected))
	for _, comp := range collected {
		components = append(
			components,
			coreapi.ComponentVersion{
				Name:        comp.Name,
				Description: comp.Description,
				Version:     comp.Version,
			},
		)
	}

	return coreapi.SystemInfo{
		Hostname:         host,
		UptimeSeconds:    uptimeSec,
		LoadAverage:      loadAvg,
		MemoryUsedBytes:  memUsedBytes,
		MemoryTotalBytes: memTotalBytes,
		DiskUsedBytes:    diskTotal - diskAvail,
		DiskTotalBytes:   diskTotal,
		Components:       components,
	}, nil
}

func readUptimeSecondsFrom(path string) (int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read uptime file failed", "path", path, "err", err)

		return 0, fmt.Errorf("read uptime %s: %w", path, err)
	}

	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, errUnexpectedUptimeFormat
	}

	secFloat, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		slog.Warn("parse uptime seconds failed", "path", path, "value", fields[0], "err", err)

		return 0, fmt.Errorf("parse uptime %s: %w", path, err)
	}

	return int64(secFloat), nil
}

func readLoadAverageFrom(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read loadavg file failed", "path", path, "err", err)

		return "", fmt.Errorf("read loadavg %s: %w", path, err)
	}

	fields := strings.Fields(string(data))
	if len(fields) < loadAvgFieldCount {
		return "", errUnexpectedLoadAvgFormat
	}

	return strings.Join(fields[:loadAvgFieldCount], " "), nil
}

func readMeminfoKBFrom(path string) (int64, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read meminfo file failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("read meminfo %s: %w", path, err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	var totalKB, availKB int64
	var gotTotal, gotAvail bool

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			value, ok := parseMeminfoLineKB(line)
			if !ok {
				return 0, 0, errParseMemTotal
			}

			totalKB = value
			gotTotal = true
		}

		if strings.HasPrefix(line, "MemAvailable:") {
			value, ok := parseMeminfoLineKB(line)
			if !ok {
				return 0, 0, errParseMemAvailable
			}

			availKB = value
			gotAvail = true
		}

		if gotTotal && gotAvail {
			break
		}
	}

	if err := scanner.Err(); err != nil {
		slog.Warn("scan meminfo file failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("scan meminfo %s: %w", path, err)
	}

	if !gotTotal || !gotAvail {
		return 0, 0, errMissingMeminfoFields
	}

	return totalKB, availKB, nil
}

func parseMeminfoLineKB(line string) (int64, bool) {
	_, rest, ok := strings.Cut(line, ":")
	if !ok {
		return 0, false
	}

	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return 0, false
	}

	value, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}

	return value, true
}

func statfsDiskBytes(path string) (int64, int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		slog.Warn("statfs failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}

	if stat.Bsize < 0 {
		slog.Warn("statfs returned negative block size", "path", path, "bsize", stat.Bsize)

		return 0, 0, errStatfsOverflow
	}

	bsize := uint64(stat.Bsize)
	total := stat.Blocks * bsize
	avail := stat.Bavail * bsize
	if total > math.MaxInt64 || avail > math.MaxInt64 {
		return 0, 0, errStatfsOverflow
	}

	return int64(total), int64(avail), nil
}
