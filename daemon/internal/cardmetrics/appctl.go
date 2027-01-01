package cardmetrics

// Reading every flow can occupy the main thread of ovs-vswitchd for
// several seconds. Periodic samples use switch totals instead. For
// example, dpctl/ct-get-nconns returns a single connection count.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	ovsPIDFileName             = "ovs-vswitchd.pid"
	maxOVSControlResponseBytes = 16 << 20
	ovsControlRequestID        = 1
	revFlowTableCounterName    = "rev_flow_table"
)

var (
	errOVSControlDeadline         = errors.New("set a deadline for reading OVS control socket")
	errOVSControlPID              = errors.New("invalid ovs-vswitchd PID")
	errOVSControlRejected         = errors.New("ovs-vswitchd rejected control socket command")
	errOVSControlResponse         = errors.New("invalid ovs-vswitchd control socket response")
	errOVSControlResponseTooLarge = errors.New(
		"ovs-vswitchd control socket response exceeded limit",
	)
	errOVSControlUnknownFormat = errors.New("unknown ovs-vswitchd control socket output format")
)

var pmdThreadHeaderPattern = regexp.MustCompile(`^pmd thread numa_id ([0-9]+) core_id ([0-9]+):$`)

// ResolveOVSControlSocket resolves the ovs-vswitchd appctl Unix socket path
// from ovs-vswitchd.pid beside the configured OpenFlow or OVSDB socket.
//
// Callstack: cardmetrics > Service > [control socket]
//
// Called by:
//
//	collectSwitchAndConntrack (service.go)
//
// What it does:
//  1. Chooses the directory of OpenFlow.Socket, falling back to Socket.
//  2. Reads ovs-vswitchd.pid and verifies a positive integer PID.
//  3. Returns <dir>/ovs-vswitchd.<pid>.ctl.
//
// Example:
//
//	With /run/openvswitch/ovs-vswitchd.pid containing "412", returns
//	"/run/openvswitch/ovs-vswitchd.412.ctl".
func ResolveOVSControlSocket(ctx context.Context, settings *ovsconfig.Config) (string, error) {
	if settings == nil {
		return "", fmt.Errorf("%w: missing OVS config", errOVSControlPID)
	}

	socketSpec := settings.Socket
	if settings.OpenFlow != nil && settings.OpenFlow.Socket != "" {
		socketSpec = settings.OpenFlow.Socket
	}

	if socketSpec == "" {
		return "", fmt.Errorf("%w: empty OVS socket path", errOVSControlPID)
	}

	dir := filepath.Dir(strings.TrimPrefix(socketSpec, "unix:"))
	pidPath := filepath.Join(dir, ovsPIDFileName)

	rawPID, err := os.ReadFile(pidPath)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: read OVS PID file failed", "path", pidPath, "err", err)

		return "", fmt.Errorf("read %s: %w", pidPath, err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || pid <= 0 {
		slog.WarnContext(
			ctx,
			"cardmetrics: invalid OVS PID",
			"path",
			pidPath,
			"err",
			errOVSControlPID,
		)

		return "", fmt.Errorf("%w in %s", errOVSControlPID, pidPath)
	}

	return filepath.Join(dir, fmt.Sprintf("ovs-vswitchd.%d.ctl", pid)), nil
}

// CollectOVSDatapath keeps hardware entries separate from datapath flows.
//
// A hardware entry can represent part of a flow.
//
// Example:
//
//	A switch can report two datapath flows and 53 hardware entries.
func CollectOVSDatapath(ctx context.Context, socket string) (*OVSDatapathMetrics, error) {
	show, err := callOVSControl(ctx, socket, "dpctl/show", nil)
	if err != nil {
		return nil, err
	}

	var metrics OVSDatapathMetrics
	metrics.AggregateOnly = true
	if err := readTotals(show, map[string]*uint64{"flows": &metrics.FlowsTotal}); err != nil {
		return nil, err
	}

	if strings.HasPrefix(strings.TrimSpace(show), "doca@") {
		metrics.Offload, err = collectOffloadStats(ctx, socket)
		if err != nil {
			return nil, err
		}
	}

	revisions, err := readControlCount(
		ctx,
		socket,
		"coverage/read-counter",
		[]string{revFlowTableCounterName},
	)
	if err != nil {
		return nil, err
	}

	metrics.RevFlowTable = &revisions

	return &metrics, nil
}

func collectOffloadStats(ctx context.Context, socket string) (*OffloadStats, error) {
	stats, err := callOVSControl(ctx, socket, "dpctl/offload-stats-show", nil)
	if err != nil {
		return nil, err
	}

	// Each queue repeats its own counts below the switch totals.
	var offload OffloadStats
	err = readTotals(
		stats,
		map[string]*uint64{
			"Total Inserted offloads":      &offload.Inserted,
			"Total Enqueued offloads":      &offload.Pending,
			"Total CT bi-dir Connections":  &offload.Bidirectional,
			"Total CT uni-dir Connections": &offload.Unidirectional,
		},
	)
	if err != nil {
		return nil, err
	}

	return &offload, nil
}

// CollectOVSConntrack reads the current number of tracked connections.
//
// OVS reports one total across all zones and address families.
//
// Example:
//
//	With 100 connections in each of two zones, OVS reports 200.
func CollectOVSConntrack(
	ctx context.Context,
	socket string,
	configuredLimit *uint32,
	natPortLimit *uint32,
) (*ConntrackMetrics, error) {
	count, err := readControlCount(ctx, socket, "dpctl/ct-get-nconns", nil)
	if err != nil {
		return nil, err
	}

	var metrics ConntrackMetrics
	metrics.AggregateOnly = true
	metrics.Total = count
	metrics.ConfiguredLimit = configuredLimit
	metrics.NATPortLimit = natPortLimit

	return &metrics, nil
}

func readControlCount(
	ctx context.Context,
	socket string,
	method string,
	params []string,
) (uint64, error) {
	raw, err := callOVSControl(ctx, socket, method, params)
	if err != nil {
		return 0, err
	}

	return parseCount(method, raw)
}

func parseCount(name, raw string) (uint64, error) {
	value, err := strconv.ParseUint(strings.TrimSpace(raw), decimalBase, bitSize64)
	if err != nil {
		slog.Warn("Invalid OVS counter", "counter", name, "err", err)

		return 0, fmt.Errorf("%w: %s: %w", errOVSControlUnknownFormat, name, err)
	}

	return value, nil
}

// Require each requested total exactly once. For example, a second
// datapath makes the flows row ambiguous.
func readTotals(raw string, counters map[string]*uint64) error {
	for line := range strings.Lines(raw) {
		label, number, _ := strings.Cut(line, ":")
		name := strings.Join(strings.Fields(label), " ")
		dest, wanted := counters[name]
		if !wanted {
			continue
		}

		if dest == nil {
			slog.Warn(
				"Duplicate switch counter",
				"counter",
				name,
				"err",
				errOVSControlUnknownFormat,
			)

			return fmt.Errorf("%w: duplicate %s", errOVSControlUnknownFormat, name)
		}

		value, err := parseCount(name, number)
		if err != nil {
			return err
		}

		*dest = value
		counters[name] = nil
	}

	for name, dest := range counters {
		if dest != nil {
			slog.Warn("Missing switch counter", "counter", name, "err", errOVSControlUnknownFormat)

			return fmt.Errorf("%w: missing %s", errOVSControlUnknownFormat, name)
		}
	}

	return nil
}

// CollectOVSPMDStats queries ovs-vswitchd over socket for DPDK/DOCA PMD thread
// cycle and packet counters via dpif-netdev/pmd-stats-show.
//
// Callstack: cardmetrics > Service > [OVS PMD stats]
//
// Called by:
//
//	collectOVSControlData (service.go)
//
// Calls:
//   - callOVSControl (appctl.go)
//   - ParseOVSPMDStats (appctl.go)
//
// What it does:
//  1. Queries dpif-netdev/pmd-stats-show over the ovs-vswitchd control socket.
//  2. Parses each PMD thread section into PMDThreadMetric entries.
//
// Example:
//
//	A PMD section for core 7 with 409766148 idle cycles returns one
//	PMDThreadMetric with CoreID 7 and IdleCycles 409766148.
func CollectOVSPMDStats(ctx context.Context, socket string) ([]PMDThreadMetric, error) {
	dump, err := callOVSControl(ctx, socket, "dpif-netdev/pmd-stats-show", nil)
	if err != nil {
		return nil, err
	}

	return ParseOVSPMDStats(dump)
}

type pmdStatKey string

const (
	pmdStatPacketsReceived  pmdStatKey = "packets received"
	pmdStatIdleCycles       pmdStatKey = "idle cycles"
	pmdStatProcessingCycles pmdStatKey = "processing cycles"
)

// ParseOVSPMDStats parses ovs-vswitchd dpif-netdev/pmd-stats-show text into
// per-core PMDThreadMetric values, ignoring the main thread section.
//
// Callstack: cardmetrics > appctl > [parse PMD stats]
//
// Called by:
//
//	CollectOVSPMDStats (appctl.go)
//
// What it does:
//  1. Starts a PMDThreadMetric for each "pmd thread numa_id <N> core_id <C>:".
//  2. Stops reading fields at "main thread:" or another non-PMD header.
//  3. Extracts "packets received", "idle cycles", and "processing cycles".
//
// Example:
//
//	"pmd thread numa_id 0 core_id 7:" with "idle cycles: 100 (100.00%)"
//	returns one PMDThreadMetric with CoreID 7 and IdleCycles 100.
func ParseOVSPMDStats(dump string) ([]PMDThreadMetric, error) {
	var threads []PMDThreadMetric
	currentIdx := -1
	packetCounts := make(map[int]bool)

	for rawLine := range strings.Lines(dump) {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}

		if match := pmdThreadHeaderPattern.FindStringSubmatch(trimmed); match != nil {
			numaID, errN := strconv.Atoi(match[1])
			coreID, errC := strconv.Atoi(match[2])
			_, exists := packetCounts[coreID]
			if errN != nil || errC != nil || exists {
				slog.Warn(
					"Invalid PMD header",
					"header",
					trimmed,
					"err",
					errOVSControlUnknownFormat,
				)

				return nil, fmt.Errorf(
					"%w: invalid PMD header %q",
					errOVSControlUnknownFormat,
					trimmed,
				)
			}

			packetCounts[coreID] = false

			var metric PMDThreadMetric
			metric.NUMAID = numaID
			metric.CoreID = coreID
			threads = append(threads, metric)
			currentIdx = len(threads) - 1

			continue
		}

		// Non-indented headers such as "main thread:" end the current PMD section.
		if rawLine[0] != ' ' && rawLine[0] != '\t' {
			currentIdx = -1

			continue
		}

		if currentIdx < 0 {
			continue
		}

		if err := parsePMDLine(&threads[currentIdx], packetCounts, trimmed); err != nil {
			return nil, err
		}
	}

	for core, measured := range packetCounts {
		if !measured {
			slog.Warn("Missing PMD packet count", "core", core, "err", errOVSControlUnknownFormat)

			return nil, fmt.Errorf(
				"%w: missing packet count for core %d",
				errOVSControlUnknownFormat,
				core,
			)
		}
	}

	return threads, nil
}

func parsePMDLine(thread *PMDThreadMetric, packetCounts map[int]bool, line string) error {
	key, rest, found := strings.Cut(line, ":")
	if !found {
		return nil
	}

	stat := pmdStatKey(strings.TrimSpace(key))
	if stat == pmdStatPacketsReceived {
		if packetCounts[thread.CoreID] {
			slog.Warn(
				"Duplicate PMD packet count",
				"core",
				thread.CoreID,
				"err",
				errOVSControlUnknownFormat,
			)

			return fmt.Errorf(
				"%w: duplicate packet count for core %d",
				errOVSControlUnknownFormat,
				thread.CoreID,
			)
		}

		count, err := parseCount(key, rest)
		if err != nil {
			return err
		}

		thread.PacketsReceived = count
		packetCounts[thread.CoreID] = true

		return nil
	}

	if stat != pmdStatIdleCycles && stat != pmdStatProcessingCycles {
		return nil
	}

	// Cycle counts may include a percentage after the integer.
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return fmt.Errorf("%w: missing %s", errOVSControlUnknownFormat, key)
	}

	cycles, err := parseCount(key, fields[0])
	if err != nil {
		return err
	}

	if stat == pmdStatIdleCycles {
		thread.IdleCycles = cycles
	} else {
		thread.ProcessingCycles = cycles
	}

	return nil
}

// ApplyPMDThreadPercents populates ProcessingPercent and IdlePollPercent on
// each current PMD thread entry using cycle deltas from prev, falling back to
// cumulative cycle ratios when prev has no matching core or zero delta.
//
// Callstack: cardmetrics > Service > [finalize snapshot]
//
// Called by:
//
//	finalizeSnapshot (service.go)
//
// What it does:
//  1. Computes monotonic deltas for ProcessingCycles and IdleCycles.
//  2. Falls back to cumulative ratios when no prior sample or delta exists.
//
// Example:
//
//	Delta processing 250 and idle 750 sets ProcessingPercent 25.0.
func ApplyPMDThreadPercents(prev, curr []PMDThreadMetric) {
	prevByCore := make(map[int]PMDThreadMetric, len(prev))
	for _, thread := range prev {
		prevByCore[thread.CoreID] = thread
	}

	for idx := range curr {
		var procCycles uint64
		var idleCycles uint64

		if old, found := prevByCore[curr[idx].CoreID]; found {
			procDelta := ComputeDelta(old.ProcessingCycles, curr[idx].ProcessingCycles)
			idleDelta := ComputeDelta(old.IdleCycles, curr[idx].IdleCycles)
			if procDelta+idleDelta > 0 {
				procCycles = procDelta
				idleCycles = idleDelta
			}
		}

		if procCycles+idleCycles == 0 {
			procCycles = curr[idx].ProcessingCycles
			idleCycles = curr[idx].IdleCycles
		}

		total := procCycles + idleCycles
		if total == 0 {
			continue
		}

		curr[idx].ProcessingPercent = (float64(procCycles) * float64(percentScale)) / float64(total)
		curr[idx].IdlePollPercent = (float64(idleCycles) * float64(percentScale)) / float64(total)
	}
}

func callOVSControl(
	ctx context.Context,
	socket string,
	method string,
	params []string,
) (string, error) {
	return callOVSControlWithLimit(ctx, socket, method, params, maxOVSControlResponseBytes)
}

func callOVSControlWithLimit(
	ctx context.Context,
	socket string,
	method string,
	params []string,
	maxBytes int64,
) (string, error) {
	conn, err := dialOVSControl(ctx, socket, method)
	if err != nil {
		return "", err
	}

	defer func() { _ = conn.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	if params == nil {
		params = []string{}
	}

	request := struct {
		Method string   `json:"method"`
		Params []string `json:"params"`
		ID     int      `json:"id"`
	}{
		Method: method,
		Params: params,
		ID:     ovsControlRequestID,
	}

	if err := json.NewEncoder(conn).Encode(request); err != nil {
		slog.WarnContext(
			ctx,
			"cardmetrics: send OVS control request failed",
			"method",
			method,
			"err",
			err,
		)

		return "", fmt.Errorf("send OVS control %s: %w", method, err)
	}

	return readOVSControlReply(ctx, conn, method, maxBytes)
}

func dialOVSControl(ctx context.Context, socket string, method string) (net.Conn, error) {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return nil, errOVSControlDeadline
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.WarnContext(
			ctx,
			"cardmetrics: OVS control socket connect failed",
			"socket",
			socket,
			"method",
			method,
			"err",
			err,
		)

		return nil, fmt.Errorf("connect OVS control socket %s: %w", socket, err)
	}

	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		slog.WarnContext(ctx, "cardmetrics: set OVS control deadline failed", "err", err)

		return nil, fmt.Errorf("set OVS control deadline: %w", err)
	}

	return conn, nil
}

func readOVSControlReply(
	ctx context.Context,
	conn net.Conn,
	method string,
	maxBytes int64,
) (string, error) {
	limited := &io.LimitedReader{R: conn, N: maxBytes + 1}

	var response struct {
		Result *string `json:"result"`
		Error  *string `json:"error"`
		ID     int     `json:"id"`
	}

	if err := json.NewDecoder(limited).Decode(&response); err != nil {
		if limited.N == 0 {
			return "", fmt.Errorf(
				"%w: %s exceeded %d bytes",
				errOVSControlResponseTooLarge,
				method,
				maxBytes,
			)
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("read OVS control %s: %w", method, ctxErr)
		}

		if _, ok := errors.AsType[net.Error](err); ok {
			slog.WarnContext(
				ctx,
				"cardmetrics: read OVS control response failed",
				"method",
				method,
				"err",
				err,
			)

			return "", fmt.Errorf("read OVS control %s: %w", method, err)
		}

		return "", fmt.Errorf("%w: decode %s response: %w", errOVSControlResponse, method, err)
	}

	if limited.N == 0 {
		return "", fmt.Errorf(
			"%w: %s exceeded %d bytes",
			errOVSControlResponseTooLarge,
			method,
			maxBytes,
		)
	}

	if response.ID != ovsControlRequestID {
		return "", fmt.Errorf(
			"%w: mismatched id %d for %s",
			errOVSControlResponse,
			response.ID,
			method,
		)
	}

	if response.Error != nil {
		return "", fmt.Errorf("%w: %s: %s", errOVSControlRejected, method, *response.Error)
	}

	if response.Result == nil {
		return "", fmt.Errorf("%w: missing result for %s", errOVSControlResponse, method)
	}

	return *response.Result, nil
}
