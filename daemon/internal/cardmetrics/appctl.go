package cardmetrics

// Bounded OVS control-socket reader queries ovs-vswitchd over its Unix JSON-RPC
// socket for datapath flow statistics, coverage counters, and OVS conntrack
// entries without invoking external commands.
//
// Example:
//
//	Input:  ovs-vswitchd control socket /run/openvswitch/ovs-vswitchd.412.ctl
//	Output: OVSDatapathMetrics and ConntrackMetrics parsed from bounded replies

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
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
	uint16Bits                 = 16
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

var (
	dpFlowPacketsPattern   = regexp.MustCompile(`(?:^|, )packets:([0-9]+)`)
	dpFlowOffloadedPattern = regexp.MustCompile(`(?:^|, )offloaded:(yes|partial|no)`)
	ctZonePattern          = regexp.MustCompile(`(?:^|,)zone=([0-9]+)`)
	coverageTotalPattern   = regexp.MustCompile(`\btotal:\s*([0-9]+)\b`)
)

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

// CollectOVSDatapath queries ovs-vswitchd over socket for datapath flow counts,
// software vs offloaded packets, stuck drop flows, and rev_flow_table totals.
//
// Callstack: cardmetrics > Service > [datapath stats]
//
// Called by:
//
//	collectSwitchAndConntrack (service.go)
//
// Calls:
//   - callOVSControl (control_socket.go)
//   - ParseOVSDatapathFlows (control_socket.go)
//   - ParseOVSCoverageCounter (control_socket.go)
//
// What it does:
//  1. Queries dpctl/dump-flows with "-m" to obtain per-flow offload and packet
//     counters.
//  2. Queries coverage/show for the rev_flow_table counter.
//  3. Returns a clear error if either response exceeds limits or has an
//     unknown output format.
//
// Example:
//
//	On a BlueField card with 400 offloaded flows and 5 software flows, returns
//	OVSDatapathMetrics with FlowsTotal 405, FlowsOffloaded 400, FlowsSoftware 5.
func CollectOVSDatapath(ctx context.Context, socket string) (*OVSDatapathMetrics, error) {
	flowDump, err := callOVSControl(ctx, socket, "dpctl/dump-flows", []string{"-m"})
	if err != nil {
		return nil, err
	}

	metrics, err := ParseOVSDatapathFlows(flowDump)
	if err != nil {
		return nil, err
	}

	covDump, covErr := callOVSControl(ctx, socket, "coverage/show", nil)
	if covErr != nil {
		slog.WarnContext(ctx, "cardmetrics: read OVS coverage/show failed", "err", covErr)

		return metrics, nil
	}

	revCount, found, parseErr := ParseOVSCoverageCounter(covDump, revFlowTableCounterName)
	if parseErr != nil {
		return nil, parseErr
	}

	if found {
		metrics.RevFlowTable = new(revCount)
	}

	return metrics, nil
}

// CollectOVSConntrack queries ovs-vswitchd over socket for active OVS
// datapath conntrack entries and aggregates them into ConntrackMetrics.
//
// Callstack: cardmetrics > Service > [OVS conntrack]
//
// Called by:
//
//	collectSwitchAndConntrack (service.go)
//
// Calls:
//   - callOVSControl (control_socket.go)
//   - ParseOVSConntrack (control_socket.go)
//
// What it does:
//  1. Queries dpctl/dump-conntrack with bounded response size and deadline.
//  2. Parses each tuple and aggregates counts, zones, IPv6 destinations, and
//     NAT port pool usage.
//
// Example:
//
//	With 1200 OVS conntrack entries in zones 1 and 2, returns ConntrackMetrics
//	with Total 1200 and per-zone counts.
func CollectOVSConntrack(
	ctx context.Context,
	socket string,
	configuredLimit *uint32,
	natPortLimit *uint32,
) (*ConntrackMetrics, error) {
	dump, err := callOVSControl(ctx, socket, "dpctl/dump-conntrack", nil)
	if err != nil {
		return nil, err
	}

	return ParseOVSConntrack(dump, configuredLimit, natPortLimit)
}

// ParseOVSDatapathFlows parses ovs-vswitchd dpctl/dump-flows -m text into
// flow counts, software vs offloaded packet sums, and stuck drop flow counts.
//
// Callstack: cardmetrics > control_socket > [parse datapath flows]
//
// Called by:
//
//	CollectOVSDatapath (control_socket.go)
//
// What it does:
//  1. Skips blank lines and known "flow-dump from ..." PMD headers.
//  2. Rejects any line missing "actions:" or "packets:" with
//     errOVSControlUnknownFormat.
//  3. Classifies offloaded:yes flows as offloaded and all others as software.
//  4. Counts flows whose action is "drop" with packets > 0 as stuck drop flows.
//
// Example:
//
//	A line with "packets:100, offloaded:yes, dp:tc, actions:2" increments
//	FlowsOffloaded by 1 and OffloadedPackets by 100.
func ParseOVSDatapathFlows(dump string) (*OVSDatapathMetrics, error) {
	var out OVSDatapathMetrics

	for rawLine := range strings.Lines(dump) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "flow-dump from ") {
			continue
		}

		beforeActions, afterActions, hasActions := strings.Cut(line, "actions:")
		if !hasActions {
			slog.Warn(
				"cardmetrics: unknown OVS datapath flow format",
				"line",
				line,
				"err",
				errOVSControlUnknownFormat,
			)

			return nil, fmt.Errorf(
				"%w: missing actions in datapath flow %q",
				errOVSControlUnknownFormat,
				line,
			)
		}

		pktMatch := dpFlowPacketsPattern.FindStringSubmatch(beforeActions)
		if pktMatch == nil {
			slog.Warn(
				"cardmetrics: missing packets in OVS datapath flow",
				"line",
				line,
				"err",
				errOVSControlUnknownFormat,
			)

			return nil, fmt.Errorf(
				"%w: missing packets in datapath flow %q",
				errOVSControlUnknownFormat,
				line,
			)
		}

		packets, err := strconv.ParseUint(pktMatch[1], decimalBase, bitSize64)
		if err != nil {
			slog.Warn(
				"cardmetrics: invalid packet count in OVS datapath flow",
				"line",
				line,
				"err",
				err,
			)

			return nil, fmt.Errorf(
				"%w: invalid packet count in %q: %w",
				errOVSControlUnknownFormat,
				line,
				err,
			)
		}

		out.FlowsTotal++

		offloadMatch := dpFlowOffloadedPattern.FindStringSubmatch(beforeActions)
		if offloadMatch != nil && offloadMatch[1] == "yes" {
			out.FlowsOffloaded++
			out.OffloadedPackets += packets
		} else {
			out.FlowsSoftware++
			out.SoftwarePackets += packets
		}

		if strings.TrimSpace(afterActions) == "drop" && packets > 0 {
			out.StuckDropFlows++
		}
	}

	return &out, nil
}

// ParseOVSCoverageCounter extracts the cumulative total for counterName from
// ovs-vswitchd coverage/show output.
//
// Callstack: cardmetrics > control_socket > [parse coverage]
//
// Called by:
//
//	CollectOVSDatapath (control_socket.go)
//
// What it does:
//  1. Validates that non-empty output contains recognizable coverage/show
//     headers or counter lines.
//  2. Returns the parsed uint64 total when counterName is present.
//
// Example:
//
//	Input "rev_flow_table 0.0/sec 0.000/sec 0.0000/sec total: 42" returns 42, true, nil.
func ParseOVSCoverageCounter(dump string, counterName string) (uint64, bool, error) {
	var sawRecognizedLine bool

	for rawLine := range strings.Lines(dump) {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "Event coverage") || strings.HasPrefix(line, "NAME ") {
			sawRecognizedLine = true

			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		totalMatch := coverageTotalPattern.FindStringSubmatch(line)
		if totalMatch == nil {
			continue
		}

		sawRecognizedLine = true
		if fields[0] != counterName {
			continue
		}

		total, err := strconv.ParseUint(totalMatch[1], decimalBase, bitSize64)
		if err != nil {
			slog.Warn("cardmetrics: invalid coverage total", "counter", counterName, "err", err)

			return 0, false, fmt.Errorf(
				"%w: invalid coverage total for %s: %w",
				errOVSControlUnknownFormat,
				counterName,
				err,
			)
		}

		return total, true, nil
	}

	if strings.TrimSpace(dump) != "" && !sawRecognizedLine {
		slog.Warn(
			"cardmetrics: unrecognized OVS coverage/show output",
			"err",
			errOVSControlUnknownFormat,
		)

		return 0, false, fmt.Errorf(
			"%w: unrecognized coverage/show output",
			errOVSControlUnknownFormat,
		)
	}

	return 0, false, nil
}

// ParseOVSConntrack parses ovs-vswitchd dpctl/dump-conntrack output into
// ConntrackMetrics using the shared tuple aggregator.
//
// Callstack: cardmetrics > control_socket > [parse OVS conntrack]
//
// Called by:
//
//	CollectOVSConntrack (control_socket.go)
//
// Calls:
//   - AggregateConntrackTuples (flows.go)
//
// What it does:
//  1. Rejects any non-empty line lacking orig=(...) and reply=(...) blocks
//     with errOVSControlUnknownFormat.
//  2. Extracts zone, orig src/dst, and reply dst/dport into ConntrackTuple.
//  3. Aggregates totals, zones, IPv6 destinations, and NAT ports.
//
// Example:
//
//	Parsing two TCP lines in zone 1 returns ConntrackMetrics with Total 2.
func ParseOVSConntrack(
	dump string,
	configuredLimit *uint32,
	natPortLimit *uint32,
) (*ConntrackMetrics, error) {
	var tuples []ConntrackTuple

	for rawLine := range strings.Lines(dump) {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		tuple, err := unmarshalOVSConntrackLine(line)
		if err != nil {
			slog.Warn("cardmetrics: unknown OVS conntrack line", "line", line, "err", err)

			return nil, err
		}

		tuples = append(tuples, tuple)
	}

	return AggregateConntrackTuples(tuples, configuredLimit, natPortLimit), nil
}

func unmarshalOVSConntrackLine(line string) (ConntrackTuple, error) {
	var tuple ConntrackTuple

	origBody, hasOrig := extractParenBlock(line, "orig=(")
	if !hasOrig {
		slog.Warn("cardmetrics: missing orig tuple in OVS conntrack", "line", line)

		return tuple, fmt.Errorf("%w: missing orig tuple in %q", errOVSControlUnknownFormat, line)
	}

	replyBody, hasReply := extractParenBlock(line, "reply=(")
	if !hasReply {
		slog.Warn("cardmetrics: missing reply tuple in OVS conntrack", "line", line)

		return tuple, fmt.Errorf("%w: missing reply tuple in %q", errOVSControlUnknownFormat, line)
	}

	origFields := parseKVFields(origBody)
	replyFields := parseKVFields(replyBody)

	origSrc, err := netip.ParseAddr(origFields["src"])
	if err != nil {
		slog.Warn("cardmetrics: invalid orig src in OVS conntrack", "line", line, "err", err)

		return tuple, fmt.Errorf(
			"%w: invalid orig src in %q: %w",
			errOVSControlUnknownFormat,
			line,
			err,
		)
	}

	origDst, err := netip.ParseAddr(origFields["dst"])
	if err != nil {
		slog.Warn("cardmetrics: invalid orig dst in OVS conntrack", "line", line, "err", err)

		return tuple, fmt.Errorf(
			"%w: invalid orig dst in %q: %w",
			errOVSControlUnknownFormat,
			line,
			err,
		)
	}

	replyDst, err := netip.ParseAddr(replyFields["dst"])
	if err != nil {
		slog.Warn("cardmetrics: invalid reply dst in OVS conntrack", "line", line, "err", err)

		return tuple, fmt.Errorf(
			"%w: invalid reply dst in %q: %w",
			errOVSControlUnknownFormat,
			line,
			err,
		)
	}

	if rawPort, hasPort := replyFields["dport"]; hasPort && rawPort != "" {
		parsedPort, portErr := strconv.ParseUint(rawPort, decimalBase, uint16Bits)
		if portErr != nil {
			slog.Warn(
				"cardmetrics: invalid reply dport in OVS conntrack",
				"line",
				line,
				"err",
				portErr,
			)

			return tuple, fmt.Errorf(
				"%w: invalid reply dport in %q: %w",
				errOVSControlUnknownFormat,
				line,
				portErr,
			)
		}

		tuple.ReplyDstPort = uint16(parsedPort)
	}

	if zoneMatch := ctZonePattern.FindStringSubmatch(line); zoneMatch != nil {
		parsedZone, zoneErr := strconv.ParseUint(zoneMatch[1], decimalBase, uint16Bits)
		if zoneErr != nil {
			slog.Warn("cardmetrics: invalid zone in OVS conntrack", "line", line, "err", zoneErr)

			return tuple, fmt.Errorf(
				"%w: invalid zone in %q: %w",
				errOVSControlUnknownFormat,
				line,
				zoneErr,
			)
		}

		tuple.Zone = uint16(parsedZone)
	}

	tuple.OrigSrc = origSrc
	tuple.OrigDst = origDst
	tuple.ReplyDst = replyDst

	return tuple, nil
}

func extractParenBlock(line, prefix string) (string, bool) {
	_, rest, found := strings.Cut(line, prefix)
	if !found {
		return "", false
	}

	body, _, closed := strings.Cut(rest, ")")
	if !closed {
		return "", false
	}

	return body, true
}

func parseKVFields(body string) map[string]string {
	fields := make(map[string]string)

	for part := range strings.SplitSeq(body, ",") {
		key, value, hasSep := strings.Cut(strings.TrimSpace(part), "=")
		if !hasSep {
			continue
		}

		fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}

	return fields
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
	raw, err := io.ReadAll(io.LimitReader(conn, maxBytes+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("read OVS control %s: %w", method, ctxErr)
		}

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

	if int64(len(raw)) > maxBytes {
		return "", fmt.Errorf(
			"%w: %s exceeded %d bytes",
			errOVSControlResponseTooLarge,
			method,
			maxBytes,
		)
	}

	var response struct {
		Result *string `json:"result"`
		Error  *string `json:"error"`
		ID     int     `json:"id"`
	}

	if err := json.Unmarshal(raw, &response); err != nil {
		return "", fmt.Errorf("%w: decode %s response: %w", errOVSControlResponse, method, err)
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
