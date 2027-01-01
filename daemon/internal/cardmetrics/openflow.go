package cardmetrics

// Poll one record per OpenFlow table, port and group. A bridge with
// 100,000 learned rules in table 6 still returns one count for that table.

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
)

const (
	ofHeaderSize          = 8
	ofMultipartHeaderSize = 16
	ofPortDescMinSize     = 40
	ofGroupStatsMinSize   = 40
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

// OpenFlowSample reports live ports, group counters and active rules per table.
type OpenFlowSample struct {
	Ports  map[string]OpenFlowPortState
	Groups []GroupMetric
	Tables []TableFlowMetric
}

// CollectOpenFlow dials the local OpenFlow 1.5 Unix management socket,
// verifies bridgeDPID when non-empty, and reads PortDesc, GroupStats, and
// TableStats multipart replies.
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

	body, err := queryOFMultipart(ctx, conn, openflow15.MultipartType_TableStats, nil)
	if err != nil {
		return nil, err
	}

	sample.Tables, err = DecodeTableStats(body)
	if err != nil {
		return nil, err
	}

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

// DecodeTableStats reads active rule counts from OpenFlow table statistics.
//
// A table can include rules from multiple controllers. Its total cannot
// identify individual rules or their owners.
//
// Example:
//
//	A table with two static rules and one learned rule reports three.
func DecodeTableStats(body []byte) ([]TableFlowMetric, error) {
	entry := openflow15.NewTableStats()
	size := int(entry.Len())
	if len(body) == 0 || len(body)%size != 0 {
		return nil, errOFMultipart
	}

	var tables []TableFlowMetric

	for len(body) > 0 {
		if err := entry.UnmarshalBinary(body[:size]); err != nil {
			slog.Warn("Invalid OpenFlow table statistics", "err", err)

			return nil, fmt.Errorf("decode table statistics: %w", err)
		}

		if entry.ActiveCount != 0 {
			tables = append(
				tables,
				TableFlowMetric{TableID: entry.TableId, FlowCount: uint64(entry.ActiveCount)},
			)
		}

		body = body[size:]
	}

	return tables, nil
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
