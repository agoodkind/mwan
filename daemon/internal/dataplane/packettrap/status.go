package packettrap

// Status reporting reads OpenFlow 1.5 meter statistics over the bridge
// management Unix socket and combines live packet and drop counters with each
// active Trap declaration.
//
// Example:
//
//	ReadMeterCounters(ctx, "/run/openvswitch/br-pc.mgmt") returns meter 1000
//	with PacketCount=12 and DroppedPackets=0, and BuildStatus pairs it with
//	the wan-48 trap name, reason, and rate limit.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"antrea.io/libOpenflow/common"
	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"
)

const (
	openFlowHeaderLen = 8
	meterAllID        = 0xffffffff
)

var errMeterHeader = errors.New("invalid OpenFlow 1.5 meter statistics header")

// Counters holds packet and byte totals read from a trap's OpenFlow meter.
type Counters struct {
	PacketCount    uint64
	ByteCount      uint64
	DroppedPackets uint64
	DroppedBytes   uint64
}

// TrapStatus is the observable runtime summary of one active packet trap.
type TrapStatus struct {
	Name          string
	Connection    string
	Reason        string
	RateLimitPPS  uint32
	FailurePolicy FailurePolicy
	MeterID       uint32
	Counters      Counters
}

// BuildStatus pairs each active Trap with its OpenFlow meter counters.
//
// Example:
//
//	Input:  active traps slice and map from ReadMeterCounters
//	Output: one TrapStatus per active trap with matched counters
func BuildStatus(traps []Trap, stats map[uint32]Counters) []TrapStatus {
	statuses := make([]TrapStatus, 0, len(traps))
	for _, trap := range traps {
		statuses = append(
			statuses,
			TrapStatus{
				Name:          trap.Name,
				Connection:    trap.Connection,
				Reason:        trap.Reason,
				RateLimitPPS:  trap.RateLimitPPS,
				FailurePolicy: trap.FailurePolicy,
				MeterID:       trap.MeterID,
				Counters:      stats[trap.MeterID],
			},
		)
	}

	return statuses
}

// ReadMeterCounters queries OFPMP_METER (MultipartType_MeterStats) on the
// OpenFlow 1.5 Unix socket and returns per-meter packet and drop totals.
//
// Example:
//
//	Input:  "/run/openvswitch/br-pc.mgmt" with active meter 1000
//	Output: map[1000]Counters{PacketCount: 12, DroppedPackets: 0}
func ReadMeterCounters(ctx context.Context, socket string) (map[uint32]Counters, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OpenFlow meter stats connection failed",
			"socket",
			socket,
			"err",
			err,
		)

		return nil, fmt.Errorf("connect to OpenFlow socket %s: %w", socket, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.DebugContext(ctx, "OpenFlow meter stats socket close failed", "err", closeErr)
		}
	}()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			slog.ErrorContext(ctx, "OpenFlow meter stats deadline failed", "err", err)

			return nil, fmt.Errorf("set OpenFlow socket deadline: %w", err)
		}
	}

	stop := context.AfterFunc(
		ctx,
		func() {
			_ = conn.Close()
		},
	)
	defer stop()

	hello := openflow15.NewOfp15Header()
	hello.Type = openflow15.Type_Hello
	if err := writeOFMessage(conn, &hello); err != nil {
		return nil, err
	}

	if _, err := readOFUntil(conn, openflow15.Type_Hello, 0); err != nil {
		return nil, err
	}

	req := new(openflow15.MultipartRequest)
	req.Header = openflow15.NewOfp15Header()
	req.Header.Type = openflow15.Type_MultiPartRequest
	req.Type = openflow15.MultipartType_MeterStats
	req.Body = []util.Message{openflow15.NewMeterMultipartRequest(meterAllID)}
	if err := writeOFMessage(conn, req); err != nil {
		return nil, err
	}

	counters := make(map[uint32]Counters)

	for {
		frame, err := readOFUntil(conn, openflow15.Type_MultiPartReply, req.Xid)
		if err != nil {
			return nil, err
		}

		reply := new(openflow15.MultipartReply)
		if err := reply.UnmarshalBinary(frame); err != nil {
			slog.ErrorContext(ctx, "OpenFlow meter stats decode failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow meter stats reply: %w", err)
		}

		for _, entry := range reply.Body {
			meterStats, ok := entry.(*openflow15.MeterStats)
			if !ok {
				continue
			}

			entryCounters := Counters{
				PacketCount:    meterStats.PacketInCount,
				ByteCount:      meterStats.ByteInCount,
				DroppedPackets: 0,
				DroppedBytes:   0,
			}
			for _, band := range meterStats.BandStats {
				entryCounters.DroppedPackets += band.PacketBandCount
				entryCounters.DroppedBytes += band.ByteBandCount
			}

			counters[meterStats.MeterId] = entryCounters
		}

		if reply.Flags&openflow15.OFPMPF_REPLY_MORE == 0 {
			break
		}
	}

	return counters, nil
}

func writeOFMessage(conn net.Conn, msg interface{ MarshalBinary() ([]byte, error) }) error {
	data, err := msg.MarshalBinary()
	if err != nil {
		slog.Error("OpenFlow meter message encode failed", "err", err)

		return fmt.Errorf("encode OpenFlow meter message: %w", err)
	}

	if _, err := conn.Write(data); err != nil {
		slog.Error("OpenFlow meter message write failed", "err", err)

		return fmt.Errorf("write OpenFlow meter message: %w", err)
	}

	return nil
}

func readOFUntil(conn net.Conn, messageType uint8, xid uint32) ([]byte, error) {
	for {
		var hdrBytes [openFlowHeaderLen]byte
		if _, err := io.ReadFull(conn, hdrBytes[:]); err != nil {
			slog.Error("OpenFlow meter header read failed", "err", err)

			return nil, fmt.Errorf("read OpenFlow header: %w", err)
		}

		var hdr common.Header
		if err := hdr.UnmarshalBinary(hdrBytes[:]); err != nil {
			slog.Error("OpenFlow meter header decode failed", "err", err)

			return nil, fmt.Errorf("decode OpenFlow header: %w", err)
		}

		if hdr.Version != openflow15.VERSION || hdr.Length < openFlowHeaderLen {
			slog.Error(
				"Invalid OpenFlow meter header",
				"version",
				hdr.Version,
				"length",
				hdr.Length,
				"err",
				errMeterHeader,
			)

			return nil, fmt.Errorf(
				"%w: version %d length %d",
				errMeterHeader,
				hdr.Version,
				hdr.Length,
			)
		}

		frame := make([]byte, hdr.Length)
		copy(frame, hdrBytes[:])
		if _, err := io.ReadFull(conn, frame[openFlowHeaderLen:]); err != nil {
			slog.Error("OpenFlow meter frame read failed", "err", err)

			return nil, fmt.Errorf("read OpenFlow frame: %w", err)
		}

		switch hdr.Type {
		case openflow15.Type_EchoRequest:
			frame[1] = openflow15.Type_EchoReply
			if _, err := conn.Write(frame); err != nil {
				slog.Error("OpenFlow meter echo reply failed", "err", err)

				return nil, fmt.Errorf("write OpenFlow echo reply: %w", err)
			}
		case openflow15.Type_Error:
			var errType, errCode uint16
			if len(frame) >= openFlowHeaderLen+4 {
				errType = binary.BigEndian.Uint16(frame[openFlowHeaderLen : openFlowHeaderLen+2])
				errCode = binary.BigEndian.Uint16(frame[openFlowHeaderLen+2 : openFlowHeaderLen+4])
			}

			slog.Error(
				"OpenFlow meter stats error reply",
				"type",
				errType,
				"code",
				errCode,
				"err",
				errMeterHeader,
			)

			return nil, fmt.Errorf(
				"%w: OpenFlow error type %d code %d",
				errMeterHeader,
				errType,
				errCode,
			)
		case messageType:
			if xid == 0 || hdr.Xid == xid {
				return frame, nil
			}
		}
	}
}
