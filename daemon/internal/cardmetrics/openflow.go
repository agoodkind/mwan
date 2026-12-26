package cardmetrics

// Read-only OpenFlow 1.5 multipart queries collect port LIVE flags, per-group
// bucket counters and empty-group checks, and per-table flow and packet totals
// (including learned table-6 entries) over the bridge management Unix socket.
//
// Example:
//
//	Input:  OpenFlow socket /run/openvswitch/br-wan.mgmt with 2 ports and 1 select group
//	Output: OpenFlowSample with port LIVE states, group bucket counters, and table totals

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"

	"antrea.io/libOpenflow/common"
	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	ofHeaderSize           = 8
	ofMultipartHeaderSize  = 16
	ofFlowDescMinSize      = 24
	ofFlowDescTableOffset  = 4
	ofFlowDescIdleOffset   = 8
	ofFlowDescHardOffset   = 10
	ofFlowDescCookieOffset = 16
	ofFlowCookieMask       = uint64(0xffffffff00000000)
	ofMatchHeaderSize      = 4
	ofStatsHeaderSize      = 4
	ofOXSHeaderSize        = 4
	ofOXSUint64Len         = 8
	ofWireAlign            = 8
	ofPortDescMinSize      = 40
	ofGroupStatsMinSize    = 40
)

var (
	errOFHeader     = errors.New("invalid OpenFlow 1.5 header")
	errOFMultipart  = errors.New("invalid OpenFlow 1.5 multipart reply")
	errOFBridgeDPID = errors.New("OpenFlow bridge datapath ID mismatch")
)

// OpenFlowPortState records the OpenFlow 1.5 port LIVE state for one port.
type OpenFlowPortState struct {
	PortNo uint32
	Name   string
	Live   bool
}

// OpenFlowSample holds decoded port LIVE flags, group bucket stats, and
// per-table flow and packet totals from one OpenFlow 1.5 readback pass.
type OpenFlowSample struct {
	Ports                map[string]OpenFlowPortState
	Groups               []GroupMetric
	Tables               []TableFlowMetric
	LearnedTable6Entries uint64
	TotalFlowPackets     uint64
	TotalFlowBytes       uint64
}

// CollectOpenFlow dials the local OpenFlow 1.5 Unix management socket,
// verifies bridgeDPID when non-empty, and reads PortDesc, GroupStats, and
// FlowStats multipart replies.
//
// Example:
//
//	Input:  socket "/run/openvswitch/br-wan.mgmt", bridgeDPID "0000000000000001"
//	Output: OpenFlowSample with port LIVE flags, group bucket counts, and table totals
func CollectOpenFlow(ctx context.Context, socket, bridgeDPID string) (*OpenFlowSample, error) {
	if socket == "" {
		return nil, nil
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: OpenFlow connect failed", "socket", socket, "err", err)

		return nil, fmt.Errorf("connect OpenFlow %s: %w", socket, err)
	}

	defer func() { _ = conn.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			slog.WarnContext(ctx, "cardmetrics: OpenFlow deadline failed", "err", err)

			return nil, fmt.Errorf("set OpenFlow deadline: %w", err)
		}
	}

	if err := handshakeOpenFlow(ctx, conn, bridgeDPID); err != nil {
		return nil, err
	}

	var sample OpenFlowSample
	sample.Ports = make(map[string]OpenFlowPortState)

	portReq := openFlowPortDescRequest{portNo: openflow15.P_ANY}
	portBody, err := queryOFMultipart(ctx, conn, openflow15.MultipartType_PortDesc, &portReq)
	if err != nil {
		return nil, err
	}

	if err := DecodeOpenFlowPortDesc(portBody, sample.Ports); err != nil {
		return nil, err
	}

	groupReq := openflow15.NewGroupMultipartRequest(openflow15.OFPG_ALL)
	groupBody, err := queryOFMultipart(ctx, conn, openflow15.MultipartType_GroupStats, groupReq)
	if err != nil {
		return nil, err
	}

	groups, err := DecodeOpenFlowGroupStats(groupBody)
	if err != nil {
		return nil, err
	}

	sample.Groups = groups

	flowReq := openflow15.NewFlowStatsRequest()
	flowReq.TableId = openflow15.OFPTT_ALL
	flowBody, err := queryOFMultipart(ctx, conn, openflow15.MultipartType_FlowDesc, flowReq)
	if err != nil {
		return nil, err
	}

	tables, learned, totalPkts, totalBytes, err := DecodeOpenFlowFlowDesc(flowBody)
	if err != nil {
		return nil, err
	}

	sample.Tables = tables
	sample.LearnedTable6Entries = learned
	sample.TotalFlowPackets = totalPkts
	sample.TotalFlowBytes = totalBytes

	return &sample, nil
}

// DecodeOpenFlowPortDesc parses concatenated OpenFlow 1.5 ofp_port records from
// OFPMP_PORT_DESC multipart reply bodies into dest keyed by port name.
//
// Example:
//
//	Input:  binary ofp_port record for "p0" with OFPPS_LIVE flag set
//	Output: dest["p0"] populated with Live true and PortNo
func DecodeOpenFlowPortDesc(body []byte, dest map[string]OpenFlowPortState) error {
	for len(body) > 0 {
		if len(body) < ofPortDescMinSize {
			slog.Warn("cardmetrics: truncated OpenFlow port desc", "err", errOFMultipart)

			return fmt.Errorf("%w: truncated port description", errOFMultipart)
		}

		size := int(binary.BigEndian.Uint16(body[4:6]))
		if size < ofPortDescMinSize || size > len(body) {
			slog.Warn(
				"cardmetrics: invalid OpenFlow port desc length",
				"size",
				size,
				"err",
				errOFMultipart,
			)

			return fmt.Errorf("%w: invalid port length %d", errOFMultipart, size)
		}

		port := openflow15.NewPort(0)
		if err := port.UnmarshalBinary(body[:size]); err != nil {
			slog.Warn("cardmetrics: decode OpenFlow port failed", "err", err)

			return fmt.Errorf("decode OpenFlow port: %w", err)
		}

		name := strings.TrimRight(string(port.Name), "\x00")
		if name != "" {
			var state OpenFlowPortState
			state.PortNo = port.PortNo
			state.Name = name
			state.Live = port.State&openflow15.PS_LIVE != 0
			dest[name] = state
		}

		body = body[size:]
	}

	return nil
}

// DecodeOpenFlowGroupStats parses concatenated OpenFlow 1.5 ofp_group_stats
// records into sorted GroupMetric entries including per-bucket counters and
// empty-group flags.
//
// Example:
//
//	Input:  binary ofp_group_stats for group 1 with two buckets
//	Output: one GroupMetric with Empty false and two GroupBucketCounter entries
func DecodeOpenFlowGroupStats(body []byte) ([]GroupMetric, error) {
	var groups []GroupMetric

	for len(body) > 0 {
		if len(body) < ofGroupStatsMinSize {
			slog.Warn("cardmetrics: truncated OpenFlow group stats", "err", errOFMultipart)

			return nil, fmt.Errorf("%w: truncated group stats", errOFMultipart)
		}

		size := int(binary.BigEndian.Uint16(body[0:2]))
		if size < ofGroupStatsMinSize || size > len(body) {
			slog.Warn(
				"cardmetrics: invalid OpenFlow group stats length",
				"size",
				size,
				"err",
				errOFMultipart,
			)

			return nil, fmt.Errorf("%w: invalid group stats length %d", errOFMultipart, size)
		}

		stats := openflow15.NewGroupStats()
		if err := stats.UnmarshalBinary(body[:size]); err != nil {
			slog.Warn("cardmetrics: decode OpenFlow group stats failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow group stats: %w", err)
		}

		var metric GroupMetric
		metric.GroupID = stats.GroupId
		metric.Empty = len(stats.Stats) == 0
		metric.PacketCount = stats.PacketCount
		metric.ByteCount = stats.ByteCount
		metric.BucketCounts = make([]GroupBucketCounter, len(stats.Stats))

		for idx, bucket := range stats.Stats {
			var counter GroupBucketCounter
			counter.Index = idx
			counter.PacketCount = bucket.PacketCount
			counter.ByteCount = bucket.ByteCount
			metric.BucketCounts[idx] = counter
		}

		groups = append(groups, metric)
		body = body[size:]
	}

	compareGroup := func(left, right GroupMetric) int {
		if left.GroupID < right.GroupID {
			return -1
		}

		if left.GroupID > right.GroupID {
			return 1
		}

		return 0
	}
	slices.SortFunc(groups, compareGroup)

	return groups, nil
}

// DecodeOpenFlowFlowDesc parses concatenated OpenFlow 1.5 ofp_flow_desc
// records into sorted per-table rule and packet totals plus mwan-owned
// learned rule counts matched by ovsconfig.FlowCookiePrefix across all tables.
//
// Example:
//
//	Input:  binary ofp_flow_desc records across arbitrary tables with mwan cookies
//	Output: per-table TableFlowMetric slice, learned count, total packets, total bytes
func DecodeOpenFlowFlowDesc(body []byte) ([]TableFlowMetric, uint64, uint64, uint64, error) {
	byTable := make(map[uint8]*TableFlowMetric)
	var learnedEntries uint64
	var totalPackets uint64
	var totalBytes uint64

	for len(body) > 0 {
		if len(body) < ofFlowDescMinSize {
			slog.Warn("cardmetrics: truncated OpenFlow flow desc", "err", errOFMultipart)

			return nil, 0, 0, 0, fmt.Errorf("%w: truncated flow desc", errOFMultipart)
		}

		size := int(binary.BigEndian.Uint16(body[0:2]))
		if size < ofFlowDescMinSize || size > len(body) {
			slog.Warn(
				"cardmetrics: invalid OpenFlow flow desc size",
				"size",
				size,
				"err",
				errOFMultipart,
			)

			return nil, 0, 0, 0, fmt.Errorf("%w: invalid flow desc length %d", errOFMultipart, size)
		}

		record := body[:size]
		tableID := record[ofFlowDescTableOffset]
		idleTimeout := binary.BigEndian.Uint16(
			record[ofFlowDescIdleOffset : ofFlowDescIdleOffset+2],
		)
		hardTimeout := binary.BigEndian.Uint16(
			record[ofFlowDescHardOffset : ofFlowDescHardOffset+2],
		)
		cookie := binary.BigEndian.Uint64(record[ofFlowDescCookieOffset : ofFlowDescCookieOffset+8])

		pkts, bytes, err := parseFlowStatsOXS(record[ofFlowDescMinSize:])
		if err != nil {
			return nil, 0, 0, 0, err
		}

		entry, exists := byTable[tableID]
		if !exists {
			var metric TableFlowMetric
			metric.TableID = tableID
			entry = &metric
			byTable[tableID] = entry
		}

		entry.FlowCount++
		entry.PacketCount += pkts
		entry.ByteCount += bytes
		totalPackets += pkts
		totalBytes += bytes

		if isMWANLearnedFlow(cookie, idleTimeout, hardTimeout) {
			learnedEntries++
		}

		body = body[size:]
	}

	tables := make([]TableFlowMetric, 0, len(byTable))

	for _, entry := range byTable {
		tables = append(tables, *entry)
	}

	compareTable := func(left, right TableFlowMetric) int {
		return int(left.TableID) - int(right.TableID)
	}
	slices.SortFunc(tables, compareTable)

	return tables, learnedEntries, totalPackets, totalBytes, nil
}

func isMWANLearnedFlow(cookie uint64, idleTimeout, hardTimeout uint16) bool {
	if cookie&ofFlowCookieMask != ovsconfig.FlowCookiePrefix {
		return false
	}

	return cookie == ovsconfig.FlowCookiePrefix || idleTimeout > 0 || hardTimeout > 0
}

func parseFlowStatsOXS(afterHeader []byte) (uint64, uint64, error) {
	if len(afterHeader) < ofMatchHeaderSize {
		slog.Warn("cardmetrics: truncated OpenFlow match block", "err", errOFMultipart)

		return 0, 0, fmt.Errorf("%w: truncated match block", errOFMultipart)
	}

	matchLen := int(binary.BigEndian.Uint16(afterHeader[2:4]))
	matchAligned := alignWire8(matchLen)
	if matchLen < ofMatchHeaderSize || matchAligned > len(afterHeader) {
		slog.Warn(
			"cardmetrics: invalid OpenFlow match length",
			"length",
			matchLen,
			"err",
			errOFMultipart,
		)

		return 0, 0, fmt.Errorf("%w: invalid match length %d", errOFMultipart, matchLen)
	}

	statsBlock := afterHeader[matchAligned:]
	if len(statsBlock) < ofStatsHeaderSize {
		return 0, 0, nil
	}

	statsLen := int(binary.BigEndian.Uint16(statsBlock[2:4]))
	if statsLen < ofStatsHeaderSize || statsLen > len(statsBlock) {
		slog.Warn(
			"cardmetrics: invalid OpenFlow stats length",
			"length",
			statsLen,
			"err",
			errOFMultipart,
		)

		return 0, 0, fmt.Errorf("%w: invalid stats length %d", errOFMultipart, statsLen)
	}

	var packets, bytes uint64
	cursor := statsBlock[ofStatsHeaderSize:statsLen]

	for len(cursor) >= ofOXSHeaderSize {
		class := binary.BigEndian.Uint16(cursor[0:2])
		field := cursor[2] >> 1
		fieldLen := int(cursor[3])
		if ofOXSHeaderSize+fieldLen > len(cursor) {
			break
		}

		payload := cursor[ofOXSHeaderSize : ofOXSHeaderSize+fieldLen]
		if class == openflow15.XSC_OPENFLOW_BASIC && fieldLen == ofOXSUint64Len {
			switch field {
			case openflow15.XST_OFB_PACKET_COUNT:
				packets = binary.BigEndian.Uint64(payload)
			case openflow15.XST_OFB_BYTE_COUNT:
				bytes = binary.BigEndian.Uint64(payload)
			}
		}

		cursor = cursor[ofOXSHeaderSize+fieldLen:]
	}

	return packets, bytes, nil
}

func alignWire8(length int) int {
	return (length + ofWireAlign - 1) &^ (ofWireAlign - 1)
}

func handshakeOpenFlow(ctx context.Context, conn net.Conn, bridgeDPID string) error {
	hello := openflow15.NewOfp15Header()
	hello.Type = openflow15.Type_Hello
	if err := sendOFMessage(ctx, conn, &hello); err != nil {
		return err
	}

	if _, err := recvOFMessage(ctx, conn, openflow15.Type_Hello, 0); err != nil {
		return err
	}

	if bridgeDPID == "" {
		return nil
	}

	req := openflow15.NewFeaturesRequest()
	if err := sendOFMessage(ctx, conn, req); err != nil {
		return err
	}

	frame, err := recvOFMessage(ctx, conn, openflow15.Type_FeaturesReply, req.Xid)
	if err != nil {
		return err
	}

	features := openflow15.NewFeaturesReply()
	if len(frame) < int(features.Len()) {
		return errOFHeader
	}

	if err := features.UnmarshalBinary(frame); err != nil {
		slog.WarnContext(ctx, "cardmetrics: decode OpenFlow features failed", "err", err)

		return fmt.Errorf("decode OpenFlow features: %w", err)
	}

	if !strings.EqualFold(hex.EncodeToString(features.DPID), bridgeDPID) {
		slog.WarnContext(
			ctx,
			"cardmetrics: OpenFlow bridge DPID mismatch",
			"expected",
			bridgeDPID,
			"err",
			errOFBridgeDPID,
		)

		return fmt.Errorf("%w: expected %s", errOFBridgeDPID, bridgeDPID)
	}

	return nil
}

type openFlowPortDescRequest struct {
	portNo uint32
}

func (r *openFlowPortDescRequest) Len() uint16 {
	return ofHeaderSize
}

func (r *openFlowPortDescRequest) MarshalBinary() ([]byte, error) {
	buf := make([]byte, ofHeaderSize)
	binary.BigEndian.PutUint32(buf[:4], r.portNo)

	return buf, nil
}

func (r *openFlowPortDescRequest) UnmarshalBinary(data []byte) error {
	if len(data) < ofHeaderSize {
		return errOFMultipart
	}

	r.portNo = binary.BigEndian.Uint32(data[:4])

	return nil
}

func queryOFMultipart(
	ctx context.Context,
	conn net.Conn,
	kind uint16,
	body util.Message,
) ([]byte, error) {
	req := new(openflow15.MultipartRequest)
	req.Header = openflow15.NewOfp15Header()
	req.Header.Type = openflow15.Type_MultiPartRequest
	req.Type = kind
	if body != nil {
		req.Body = []util.Message{body}
	}

	if err := sendOFMessage(ctx, conn, req); err != nil {
		return nil, err
	}

	var combined []byte

	for {
		frame, err := recvOFMessage(ctx, conn, openflow15.Type_MultiPartReply, req.Xid)
		if err != nil {
			return nil, err
		}

		if len(frame) < ofMultipartHeaderSize ||
			binary.BigEndian.Uint16(frame[ofHeaderSize:ofHeaderSize+2]) != kind {
			return nil, errOFMultipart
		}

		combined = append(combined, frame[ofMultipartHeaderSize:]...)
		flags := binary.BigEndian.Uint16(frame[ofHeaderSize+2 : ofHeaderSize+4])
		if flags&openflow15.OFPMPF_REPLY_MORE == 0 {
			return combined, nil
		}
	}
}

func sendOFMessage(ctx context.Context, conn net.Conn, message util.Message) error {
	frame, err := message.MarshalBinary()
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: encode OpenFlow message failed", "err", err)

		return fmt.Errorf("encode OpenFlow message: %w", err)
	}

	if _, err := conn.Write(frame); err != nil {
		slog.WarnContext(ctx, "cardmetrics: write OpenFlow message failed", "err", err)

		return fmt.Errorf("write OpenFlow message: %w", err)
	}

	return nil
}

func recvOFMessage(
	ctx context.Context,
	conn net.Conn,
	wantType uint8,
	wantXid uint32,
) ([]byte, error) {
	for {
		var encoded [ofHeaderSize]byte
		if _, err := io.ReadFull(conn, encoded[:]); err != nil {
			slog.WarnContext(ctx, "cardmetrics: read OpenFlow header failed", "err", err)

			return nil, fmt.Errorf("read OpenFlow header: %w", err)
		}

		var header common.Header
		if err := header.UnmarshalBinary(encoded[:]); err != nil {
			slog.WarnContext(ctx, "cardmetrics: decode OpenFlow header failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow header: %w", err)
		}

		if header.Version != openflow15.VERSION || header.Length < ofHeaderSize {
			return nil, errOFHeader
		}

		frame := make([]byte, header.Length)
		copy(frame, encoded[:])
		if _, err := io.ReadFull(conn, frame[ofHeaderSize:]); err != nil {
			slog.WarnContext(ctx, "cardmetrics: read OpenFlow body failed", "err", err)

			return nil, fmt.Errorf("read OpenFlow body: %w", err)
		}

		switch header.Type {
		case openflow15.Type_EchoRequest:
			frame[1] = openflow15.Type_EchoReply
			if _, err := conn.Write(frame); err != nil {
				slog.WarnContext(ctx, "cardmetrics: write OpenFlow echo failed", "err", err)

				return nil, fmt.Errorf("write OpenFlow echo: %w", err)
			}
		case openflow15.Type_Error:
			if len(frame) >= ofHeaderSize+4 {
				errType := binary.BigEndian.Uint16(frame[ofHeaderSize : ofHeaderSize+2])
				errCode := binary.BigEndian.Uint16(frame[ofHeaderSize+2 : ofHeaderSize+4])

				return nil, fmt.Errorf(
					"%w: ofp_error type=%d code=%d want_type=%d",
					errOFMultipart,
					errType,
					errCode,
					wantType,
				)
			}

			return nil, errOFMultipart
		case wantType:
			if wantXid == 0 || header.Xid == wantXid {
				return frame, nil
			}
		}
	}
}
