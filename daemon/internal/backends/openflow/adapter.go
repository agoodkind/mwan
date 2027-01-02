// Package openflow reads constant-size OpenFlow 1.5 PortDesc, GroupStats,
// TableStats, and AggregateStats replies over the bridge management socket so
// learned rule counts and packet totals never dump individual flow entries.
//
// Example:
//
//	Input:  socket "/run/openvswitch/br-wan.mgmt", bridgeDPID "0000000000000001"
//	Output: OpenFlowSample with port LIVE flags, groups, table totals, and learned count
package openflow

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

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/ovsconfig"
)

const (
	ofHeaderSize          = 8
	ofMultipartHeaderSize = 16
	ofStatsHeaderSize     = 4
	ofOXSHeaderSize       = 4
	ofOXSUint32Len        = 4
	ofOXSUint64Len        = 8
	ofPortDescMinSize     = 40
	ofGroupStatsMinSize   = 40
	exactCookieMask       = ^uint64(0)
)

var (
	errOFHeader     = errors.New("invalid OpenFlow 1.5 header")
	errOFMultipart  = errors.New("invalid OpenFlow 1.5 multipart reply")
	errOFBridgeDPID = errors.New("OpenFlow bridge datapath ID mismatch")
)

// Adapter implements cardmetrics.OpenFlowSource over a local OpenFlow 1.5 Unix
// management socket using constant-size aggregate queries.
type Adapter struct{}

// New constructs an OpenFlow 1.5 OpenFlowSource adapter.
//
// Example:
//
//	Input:  none
//	Output: ready *Adapter implementing cardmetrics.OpenFlowSource
func New() *Adapter {
	return &Adapter{}
}

// CollectOpenFlow queries PortDesc, GroupStats, TableStats, and AggregateStats
// over socket and returns a cardmetrics.OpenFlowSample without dumping rules.
//
// Example:
//
//	Input:  socket "/run/openvswitch/br-wan.mgmt", bridgeDPID "0000000000000001"
//	Output: OpenFlowSample with LearnedTable6Entries from OFPMP_AGGREGATE_STATS
func (*Adapter) CollectOpenFlow(
	ctx context.Context,
	socket string,
	bridgeDPID string,
) (*cardmetrics.OpenFlowSample, error) {
	if socket == "" {
		return nil, nil
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.WarnContext(ctx, "openflow: connect failed", "socket", socket, "err", err)

		return nil, fmt.Errorf("connect OpenFlow %s: %w", socket, err)
	}

	defer func() { _ = conn.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			slog.WarnContext(ctx, "openflow: set deadline failed", "err", err)

			return nil, fmt.Errorf("set OpenFlow deadline: %w", err)
		}
	}

	if err := handshake(ctx, conn, bridgeDPID); err != nil {
		return nil, err
	}

	return readSample(ctx, conn)
}

func readSample(ctx context.Context, conn net.Conn) (*cardmetrics.OpenFlowSample, error) {
	var sample cardmetrics.OpenFlowSample
	sample.Ports = make(map[string]cardmetrics.OpenFlowPortState)

	portReq := portDescRequest{portNo: openflow15.P_ANY}
	portBody, err := queryMultipart(ctx, conn, openflow15.MultipartType_PortDesc, &portReq)
	if err != nil {
		return nil, err
	}

	if err := DecodePortDesc(portBody, sample.Ports); err != nil {
		slog.WarnContext(ctx, "openflow: decode port desc failed", "err", err)

		return nil, fmt.Errorf("decode OpenFlow port desc: %w", err)
	}

	groupReq := openflow15.NewGroupMultipartRequest(openflow15.OFPG_ALL)
	groupBody, err := queryMultipart(ctx, conn, openflow15.MultipartType_GroupStats, groupReq)
	if err != nil {
		return nil, err
	}

	groups, err := DecodeGroupStats(groupBody)
	if err != nil {
		slog.WarnContext(ctx, "openflow: decode group stats failed", "err", err)

		return nil, fmt.Errorf("decode OpenFlow group stats: %w", err)
	}

	sample.Groups = groups

	tableBody, err := queryMultipart(ctx, conn, openflow15.MultipartType_TableStats, nil)
	if err != nil {
		return nil, err
	}

	tables, err := DecodeTableStats(tableBody)
	if err != nil {
		return nil, err
	}

	sample.Tables = tables

	learnedReq := openflow15.NewAggregateStatsRequest()
	learnedReq.TableId = openflow15.OFPTT_ALL
	learnedReq.Cookie = ovsconfig.FlowCookiePrefix
	learnedReq.CookieMask = exactCookieMask
	learnedBody, err := queryMultipart(
		ctx,
		conn,
		openflow15.MultipartType_AggregateStats,
		learnedReq,
	)
	if err != nil {
		return nil, err
	}

	learnedCount, _, _, err := DecodeAggregateStats(learnedBody)
	if err != nil {
		return nil, err
	}

	sample.LearnedTable6Entries = learnedCount

	totalReq := openflow15.NewAggregateStatsRequest()
	totalReq.TableId = openflow15.OFPTT_ALL
	totalBody, err := queryMultipart(ctx, conn, openflow15.MultipartType_AggregateStats, totalReq)
	if err != nil {
		return nil, err
	}

	_, totalPkts, totalBytes, err := DecodeAggregateStats(totalBody)
	if err != nil {
		return nil, err
	}

	sample.TotalFlowPackets = totalPkts
	sample.TotalFlowBytes = totalBytes

	return &sample, nil
}

// DecodePortDesc parses concatenated OpenFlow 1.5 ofp_port records from
// OFPMP_PORT_DESC multipart reply bodies into dest keyed by port name.
//
// Example:
//
//	Input:  binary ofp_port record for "p0" with OFPPS_LIVE flag set
//	Output: dest["p0"] populated with Live true and PortNo
func DecodePortDesc(body []byte, dest map[string]cardmetrics.OpenFlowPortState) error {
	for len(body) > 0 {
		if len(body) < ofPortDescMinSize {
			slog.Warn("openflow: truncated port desc", "err", errOFMultipart)

			return fmt.Errorf("%w: truncated port description", errOFMultipart)
		}

		size := int(binary.BigEndian.Uint16(body[4:6]))
		if size < ofPortDescMinSize || size > len(body) {
			slog.Warn("openflow: invalid port desc length", "size", size, "err", errOFMultipart)

			return fmt.Errorf("%w: invalid port length %d", errOFMultipart, size)
		}

		port := openflow15.NewPort(0)
		if err := port.UnmarshalBinary(body[:size]); err != nil {
			slog.Warn("openflow: decode port failed", "err", err)

			return fmt.Errorf("decode OpenFlow port: %w", err)
		}

		name := strings.TrimRight(string(port.Name), "\x00")
		if name != "" {
			var state cardmetrics.OpenFlowPortState
			state.PortNo = port.PortNo
			state.Name = name
			state.Live = port.State&openflow15.PS_LIVE != 0
			dest[name] = state
		}

		body = body[size:]
	}

	return nil
}

// DecodeGroupStats parses concatenated OpenFlow 1.5 ofp_group_stats
// records into sorted GroupMetric entries including per-bucket counters and
// empty-group flags.
//
// Example:
//
//	Input:  binary ofp_group_stats for group 1 with two buckets
//	Output: one GroupMetric with Empty false and two GroupBucketCounter entries
func DecodeGroupStats(body []byte) ([]cardmetrics.GroupMetric, error) {
	var groups []cardmetrics.GroupMetric

	for len(body) > 0 {
		if len(body) < ofGroupStatsMinSize {
			slog.Warn("openflow: truncated group stats", "err", errOFMultipart)

			return nil, fmt.Errorf("%w: truncated group stats", errOFMultipart)
		}

		size := int(binary.BigEndian.Uint16(body[0:2]))
		if size < ofGroupStatsMinSize || size > len(body) {
			slog.Warn("openflow: invalid group stats length", "size", size, "err", errOFMultipart)

			return nil, fmt.Errorf("%w: invalid group stats length %d", errOFMultipart, size)
		}

		stats := openflow15.NewGroupStats()
		if err := stats.UnmarshalBinary(body[:size]); err != nil {
			slog.Warn("openflow: decode group stats failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow group stats: %w", err)
		}

		var metric cardmetrics.GroupMetric
		metric.GroupID = stats.GroupId
		metric.Empty = len(stats.Stats) == 0
		metric.PacketCount = stats.PacketCount
		metric.ByteCount = stats.ByteCount
		metric.BucketCounts = make([]cardmetrics.GroupBucketCounter, len(stats.Stats))

		for idx, bucket := range stats.Stats {
			var counter cardmetrics.GroupBucketCounter
			counter.Index = idx
			counter.PacketCount = bucket.PacketCount
			counter.ByteCount = bucket.ByteCount
			metric.BucketCounts[idx] = counter
		}

		groups = append(groups, metric)
		body = body[size:]
	}

	compareGroup := func(left, right cardmetrics.GroupMetric) int {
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

// DecodeTableStats reads active rule counts per table from an OFPMP_TABLE_STATS
// multipart reply body.
//
// Example:
//
//	Input:  binary ofp_table_stats records where table 0 has 12 active rules
//	Output: []TableFlowMetric containing TableID 0 with FlowCount 12
func DecodeTableStats(body []byte) ([]cardmetrics.TableFlowMetric, error) {
	entry := openflow15.NewTableStats()
	size := int(entry.Len())
	if len(body) == 0 || len(body)%size != 0 {
		return nil, errOFMultipart
	}

	var tables []cardmetrics.TableFlowMetric

	for len(body) > 0 {
		if err := entry.UnmarshalBinary(body[:size]); err != nil {
			slog.Warn("openflow: decode table stats failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow table stats: %w", err)
		}

		if entry.ActiveCount != 0 {
			tables = append(
				tables,
				cardmetrics.TableFlowMetric{
					TableID:     entry.TableId,
					FlowCount:   uint64(entry.ActiveCount),
					PacketCount: 0,
					ByteCount:   0,
				},
			)
		}

		body = body[size:]
	}

	return tables, nil
}

// DecodeAggregateStats parses an OpenFlow 1.5 OFPMP_AGGREGATE_STATS reply body
// into aggregate flow, packet, and byte counts from its ofp_stats OXS fields.
//
// Example:
//
//	Input:  OFPMP_AGGREGATE_STATS reply body with flow_count 42, packets 1000, bytes 64000
//	Output: 42, 1000, 64000, nil
func DecodeAggregateStats(body []byte) (uint64, uint64, uint64, error) {
	if len(body) < ofStatsHeaderSize {
		slog.Warn("openflow: truncated aggregate stats", "len", len(body), "err", errOFMultipart)

		return 0, 0, 0, fmt.Errorf("%w: truncated aggregate stats", errOFMultipart)
	}

	statsLen := int(binary.BigEndian.Uint16(body[2:4]))
	if statsLen < ofStatsHeaderSize || statsLen > len(body) {
		slog.Warn(
			"openflow: invalid aggregate stats length",
			"len",
			statsLen,
			"err",
			errOFMultipart,
		)

		return 0, 0, 0, fmt.Errorf(
			"%w: invalid aggregate stats length %d",
			errOFMultipart,
			statsLen,
		)
	}

	var flows, packets, bytes uint64
	cursor := body[ofStatsHeaderSize:statsLen]

	for len(cursor) >= ofOXSHeaderSize {
		class := binary.BigEndian.Uint16(cursor[0:2])
		field := cursor[2] >> 1
		fieldLen := int(cursor[3])
		if ofOXSHeaderSize+fieldLen > len(cursor) {
			break
		}

		payload := cursor[ofOXSHeaderSize : ofOXSHeaderSize+fieldLen]
		if class == openflow15.XSC_OPENFLOW_BASIC {
			switch {
			case field == openflow15.XST_OFB_FLOW_COUNT && fieldLen == ofOXSUint32Len:
				flows = uint64(binary.BigEndian.Uint32(payload))
			case field == openflow15.XST_OFB_FLOW_COUNT && fieldLen == ofOXSUint64Len:
				flows = binary.BigEndian.Uint64(payload)
			case field == openflow15.XST_OFB_PACKET_COUNT && fieldLen == ofOXSUint64Len:
				packets = binary.BigEndian.Uint64(payload)
			case field == openflow15.XST_OFB_BYTE_COUNT && fieldLen == ofOXSUint64Len:
				bytes = binary.BigEndian.Uint64(payload)
			}
		}

		cursor = cursor[ofOXSHeaderSize+fieldLen:]
	}

	return flows, packets, bytes, nil
}

func handshake(ctx context.Context, conn net.Conn, bridgeDPID string) error {
	hello := openflow15.NewOfp15Header()
	hello.Type = openflow15.Type_Hello
	if err := sendMessage(ctx, conn, &hello); err != nil {
		return err
	}

	if _, err := recvMessage(ctx, conn, openflow15.Type_Hello, 0); err != nil {
		return err
	}

	if bridgeDPID == "" {
		return nil
	}

	req := openflow15.NewFeaturesRequest()
	if err := sendMessage(ctx, conn, req); err != nil {
		return err
	}

	frame, err := recvMessage(ctx, conn, openflow15.Type_FeaturesReply, req.Xid)
	if err != nil {
		return err
	}

	features := openflow15.NewFeaturesReply()
	if len(frame) < int(features.Len()) {
		return errOFHeader
	}

	if err := features.UnmarshalBinary(frame); err != nil {
		slog.WarnContext(ctx, "openflow: decode features failed", "err", err)

		return fmt.Errorf("decode OpenFlow features: %w", err)
	}

	if !strings.EqualFold(hex.EncodeToString(features.DPID), bridgeDPID) {
		slog.WarnContext(
			ctx,
			"openflow: bridge DPID mismatch",
			"expected",
			bridgeDPID,
			"err",
			errOFBridgeDPID,
		)

		return fmt.Errorf("%w: expected %s", errOFBridgeDPID, bridgeDPID)
	}

	return nil
}

type portDescRequest struct {
	portNo uint32
}

func (*portDescRequest) Len() uint16 {
	return ofHeaderSize
}

func (r *portDescRequest) MarshalBinary() ([]byte, error) {
	buf := make([]byte, ofHeaderSize)
	binary.BigEndian.PutUint32(buf[:4], r.portNo)

	return buf, nil
}

func (r *portDescRequest) UnmarshalBinary(data []byte) error {
	if len(data) < ofHeaderSize {
		return errOFMultipart
	}

	r.portNo = binary.BigEndian.Uint32(data[:4])

	return nil
}

func queryMultipart(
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

	if err := sendMessage(ctx, conn, req); err != nil {
		return nil, err
	}

	var combined []byte

	for {
		frame, err := recvMessage(ctx, conn, openflow15.Type_MultiPartReply, req.Xid)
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

func sendMessage(ctx context.Context, conn net.Conn, message util.Message) error {
	frame, err := message.MarshalBinary()
	if err != nil {
		slog.WarnContext(ctx, "openflow: encode message failed", "err", err)

		return fmt.Errorf("encode OpenFlow message: %w", err)
	}

	if _, err := conn.Write(frame); err != nil {
		slog.WarnContext(ctx, "openflow: write message failed", "err", err)

		return fmt.Errorf("write OpenFlow message: %w", err)
	}

	return nil
}

func recvMessage(
	ctx context.Context,
	conn net.Conn,
	wantType uint8,
	wantXid uint32,
) ([]byte, error) {
	for {
		var encoded [ofHeaderSize]byte
		if _, err := io.ReadFull(conn, encoded[:]); err != nil {
			slog.WarnContext(ctx, "openflow: read header failed", "err", err)

			return nil, fmt.Errorf("read OpenFlow header: %w", err)
		}

		var header common.Header
		if err := header.UnmarshalBinary(encoded[:]); err != nil {
			slog.WarnContext(ctx, "openflow: decode header failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow header: %w", err)
		}

		if header.Version != openflow15.VERSION || header.Length < ofHeaderSize {
			return nil, errOFHeader
		}

		frame := make([]byte, header.Length)
		copy(frame, encoded[:])
		if _, err := io.ReadFull(conn, frame[ofHeaderSize:]); err != nil {
			slog.WarnContext(ctx, "openflow: read body failed", "err", err)

			return nil, fmt.Errorf("read OpenFlow body: %w", err)
		}

		switch header.Type {
		case openflow15.Type_EchoRequest:
			frame[1] = openflow15.Type_EchoReply
			if _, err := conn.Write(frame); err != nil {
				slog.WarnContext(ctx, "openflow: write echo failed", "err", err)

				return nil, fmt.Errorf("write OpenFlow echo: %w", err)
			}
		case openflow15.Type_Error:
			return nil, errOFMultipart
		case wantType:
			if wantXid == 0 || header.Xid == wantXid {
				return frame, nil
			}
		}
	}
}
