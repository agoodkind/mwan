package telemetry

// DPDK telemetry v2 Unix SOCK_SEQPACKET client reads ethdev port stats,
// xstats, MTU, queue descriptors, hairpin out-of-buffer drops, and EAL heap
// memory without invoking external scripts or binaries.
//
// Example:
//
//	Input:  socket path /var/run/dpdk/rte/dpdk_telemetry.v2
//	Output: DPDKMetrics with per-port counters and heap totals, or nil when absent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"goodkind.io/mwan/core/cardmetrics"
)

const (
	dpdkDefaultBufSize = 16384
	dpdkMinBufSize     = 4096
	dpdkMaxBufSize     = 262144
)

type dpdkHandshake struct {
	Version      string `json:"version"`
	PID          int    `json:"pid"`
	MaxOutputLen int    `json:"max_output_len"`
}

// ReadDPDKTelemetry queries a running DPDK telemetry v2 Unix SEQPACKET socket
// for ethdev port counters, xstats, queue descriptors, and EAL heap totals.
//
// When socketPath is empty or the socket does not exist, ReadDPDKTelemetry
// returns nil with a nil error because DPDK telemetry is optional.
//
// Example:
//
//	Input:  socket /var/run/dpdk/rte/dpdk_telemetry.v2 with 2 ethdev ports
//	Output: DPDKMetrics containing both ports and EAL heap byte totals
func ReadDPDKTelemetry(ctx context.Context, socketPath string) (*cardmetrics.DPDKMetrics, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, nil
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unixpacket", socketPath)
	if err != nil {
		if isDPDKSocketAbsent(err) {
			return nil, nil
		}

		slog.WarnContext(
			ctx,
			"cardmetrics: connect DPDK telemetry failed",
			"socket",
			socketPath,
			"err",
			err,
		)

		return nil, fmt.Errorf("dial DPDK telemetry %s: %w", socketPath, err)
	}

	defer func() { _ = conn.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			slog.WarnContext(ctx, "cardmetrics: set DPDK deadline failed", "err", err)

			return nil, fmt.Errorf("set DPDK telemetry deadline: %w", err)
		}
	}

	handshake, err := readDPDKHandshake(conn)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: read DPDK handshake failed", "err", err)

		return nil, fmt.Errorf("read DPDK telemetry handshake: %w", err)
	}

	bufSize := clampDPDKBufSize(handshake.MaxOutputLen)

	var result cardmetrics.DPDKMetrics
	result.SocketPath = socketPath
	result.Version = handshake.Version
	result.PID = handshake.PID

	if portIDs, listErr := queryDPDKPortList(conn, bufSize); listErr == nil {
		for _, portID := range portIDs {
			if ctx.Err() != nil {
				break
			}

			result.Ports = append(result.Ports, queryDPDKPort(conn, bufSize, portID))
		}
	}

	result.Heaps = queryDPDKHeaps(conn, bufSize)

	return &result, nil
}

func isDPDKSocketAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ECONNREFUSED)
}

func clampDPDKBufSize(maxLen int) int {
	if maxLen <= 0 {
		return dpdkDefaultBufSize
	}

	return min(max(maxLen, dpdkMinBufSize), dpdkMaxBufSize)
}

func readDPDKHandshake(conn net.Conn) (dpdkHandshake, error) {
	buf := make([]byte, dpdkMinBufSize)
	readBytes, err := conn.Read(buf)
	if err != nil {
		slog.Warn("cardmetrics: read DPDK handshake bytes failed", "err", err)

		return dpdkHandshake{}, fmt.Errorf("read DPDK handshake: %w", err)
	}

	var handshake dpdkHandshake
	if err := json.Unmarshal(buf[:readBytes], &handshake); err != nil {
		slog.Warn("cardmetrics: decode DPDK handshake failed", "err", err)

		return dpdkHandshake{}, fmt.Errorf("decode DPDK handshake: %w", err)
	}

	return handshake, nil
}

func queryDPDKCommand(conn net.Conn, bufSize int, command string) ([]byte, error) {
	if _, err := conn.Write([]byte(command)); err != nil {
		slog.Warn("cardmetrics: write DPDK command failed", "command", command, "err", err)

		return nil, fmt.Errorf("write DPDK command %s: %w", command, err)
	}

	buf := make([]byte, bufSize)
	readBytes, err := conn.Read(buf)
	if err != nil {
		slog.Warn("cardmetrics: read DPDK response failed", "command", command, "err", err)

		return nil, fmt.Errorf("read DPDK command %s: %w", command, err)
	}

	return buf[:readBytes], nil
}

func queryDPDKPortList(conn net.Conn, bufSize int) ([]int, error) {
	raw, err := queryDPDKCommand(conn, bufSize, "/ethdev/list")
	if err != nil {
		return nil, err
	}

	var resp map[string][]int
	if err := json.Unmarshal(raw, &resp); err != nil {
		slog.Warn("cardmetrics: decode DPDK port list failed", "err", err)

		return nil, fmt.Errorf("decode DPDK port list: %w", err)
	}

	return resp["/ethdev/list"], nil
}

func queryDPDKPort(conn net.Conn, bufSize int, portID int) cardmetrics.DPDKPortMetric {
	var port cardmetrics.DPDKPortMetric
	port.PortID = portID
	idStr := strconv.Itoa(portID)

	readDPDKPortInfo(conn, bufSize, idStr, &port)
	readDPDKPortStats(conn, bufSize, idStr, &port)
	readDPDKPortXStats(conn, bufSize, idStr, &port)
	readDPDKPortQueues(conn, bufSize, idStr, &port)

	return port
}

func readDPDKPortInfo(conn net.Conn, bufSize int, idStr string, port *cardmetrics.DPDKPortMetric) {
	raw, err := queryDPDKCommand(conn, bufSize, "/ethdev/info,"+idStr)
	if err != nil {
		return
	}

	var resp map[string]struct {
		Name string `json:"name"`
		MTU  uint32 `json:"mtu"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return
	}

	if info, ok := resp["/ethdev/info"]; ok {
		port.Name = info.Name
		port.MTU = info.MTU
	}
}

func readDPDKPortStats(
	conn net.Conn,
	bufSize int,
	idStr string,
	port *cardmetrics.DPDKPortMetric,
) {
	raw, err := queryDPDKCommand(conn, bufSize, "/ethdev/stats,"+idStr)
	if err != nil {
		return
	}

	var resp map[string]struct {
		IPackets uint64 `json:"ipackets"`
		OPackets uint64 `json:"opackets"`
		IBytes   uint64 `json:"ibytes"`
		OBytes   uint64 `json:"obytes"`
		IMissed  uint64 `json:"imissed"`
		OErrors  uint64 `json:"oerrors"`
	}
	if json.Unmarshal(raw, &resp) != nil {
		return
	}

	if stats, ok := resp["/ethdev/stats"]; ok {
		port.IPackets = stats.IPackets
		port.OPackets = stats.OPackets
		port.IBytes = stats.IBytes
		port.OBytes = stats.OBytes
		port.IMissed = stats.IMissed
		port.OErrors = stats.OErrors
	}
}

func readDPDKPortXStats(
	conn net.Conn,
	bufSize int,
	idStr string,
	port *cardmetrics.DPDKPortMetric,
) {
	raw, err := queryDPDKCommand(conn, bufSize, "/ethdev/xstats,"+idStr)
	if err != nil {
		return
	}

	var resp map[string]map[string]uint64
	if json.Unmarshal(raw, &resp) != nil {
		return
	}

	if xstats, ok := resp["/ethdev/xstats"]; ok {
		applyDPDKXStats(port, xstats)
	}
}

func readDPDKPortQueues(
	conn net.Conn,
	bufSize int,
	idStr string,
	port *cardmetrics.DPDKPortMetric,
) {
	if raw, err := queryDPDKCommand(conn, bufSize, "/ethdev/rxq_info,"+idStr+",0"); err == nil {
		var resp map[string]struct {
			NbDesc uint32 `json:"nb_desc"`
		}
		if json.Unmarshal(raw, &resp) == nil {
			if rxq, ok := resp["/ethdev/rxq_info"]; ok {
				port.RXDescriptors = rxq.NbDesc
			}
		}
	}

	if raw, err := queryDPDKCommand(conn, bufSize, "/ethdev/txq_info,"+idStr+",0"); err == nil {
		var resp map[string]struct {
			NbDesc uint32 `json:"nb_desc"`
		}
		if json.Unmarshal(raw, &resp) == nil {
			if txq, ok := resp["/ethdev/txq_info"]; ok {
				port.TXDescriptors = txq.NbDesc
			}
		}
	}
}

func applyDPDKXStats(port *cardmetrics.DPDKPortMetric, xstats map[string]uint64) {
	if value, ok := xstats["rx_out_of_buffer"]; ok {
		port.RXOutOfBuffer = value
	}

	if value, ok := xstats["rx_phy_discard_packets"]; ok {
		port.RXPhyDiscardPkts = value
	}

	if value, ok := xstats["tx_phy_discard_packets"]; ok {
		port.TXPhyDiscardPkts = value
	}

	if value, ok := xstats["hairpin_out_of_buffer"]; ok {
		port.HairpinOutOfBuffer = value
	}

	if value, ok := xstats["rx_missed_errors"]; ok && port.IMissed == 0 {
		port.IMissed = value
	}
}

func queryDPDKHeaps(conn net.Conn, bufSize int) []cardmetrics.DPDKHeapMetric {
	raw, err := queryDPDKCommand(conn, bufSize, "/eal/heap_list")
	if err != nil {
		return nil
	}

	var listResp map[string][]int
	if json.Unmarshal(raw, &listResp) != nil {
		return nil
	}

	heapIDs := listResp["/eal/heap_list"]
	heaps := make([]cardmetrics.DPDKHeapMetric, 0, len(heapIDs))

	for _, heapID := range heapIDs {
		cmd := "/eal/heap_info," + strconv.Itoa(heapID)
		infoRaw, infoErr := queryDPDKCommand(conn, bufSize, cmd)
		if infoErr != nil {
			continue
		}

		var infoResp map[string]struct {
			HeapTotalszBytes uint64 `json:"Heap_totalsz_bytes"`
			HeapFreeszBytes  uint64 `json:"Heap_freesz_bytes"`
			AllocSize        uint64 `json:"Alloc_size"`
		}
		if json.Unmarshal(infoRaw, &infoResp) != nil {
			continue
		}

		if info, ok := infoResp["/eal/heap_info"]; ok {
			var heap cardmetrics.DPDKHeapMetric
			heap.HeapID = heapID
			heap.TotalBytes = info.HeapTotalszBytes
			heap.FreeBytes = info.HeapFreeszBytes
			heap.AllocBytes = info.AllocSize
			heaps = append(heaps, heap)
		}
	}

	return heaps
}
