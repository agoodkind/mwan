package openflow

// An OpenFlow flow monitor tracks foreign table occupancy for NPTv6 table
// allocation. A foreign rule without table references reserves its own table.
// When a foreign update modifies, removes, or references another table, the
// watch invalidates cached occupancy and triggers a full snapshot read.
//
// Example:
//
//	foreign controller adds flow in table 42 -> tableWatch marks table 42 used

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"antrea.io/libOpenflow/common"
	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/ovs"
)

var errMonitorDisconnected = errors.New("OpenFlow monitor disconnected")

type occupancy struct {
	tables     [256]byte
	generation uint64
	verified   bool
}

type tableWatch struct {
	parser   ovs.FlowParser
	conn     net.Conn
	bridge   string
	done     chan struct{}
	previous []byte
	request  func(string)

	mu       sync.Mutex
	state    occupancy
	revision uint64
	barrier  uint32
	reply    chan occupancy
}

func (watch *tableWatch) currentRevision() uint64 {
	if watch == nil {
		return 0
	}

	watch.mu.Lock()
	defer watch.mu.Unlock()

	return watch.revision
}

func (watch *tableWatch) subscribe(ctx context.Context) error {
	request := openflow15.NewFlowMonitorRequest(1)
	request.OutPort = openflow15.P_ANY
	request.OutGroup = openflow15.OFPG_ANY
	request.TableId = openflow15.OFPTT_ALL
	request.Flags = openflow15.FMF_INSTRUCTIONS | openflow15.FMF_ADD | openflow15.FMF_MODIFY | openflow15.FMF_REMOVED
	// A separate reconciliation reads the initial snapshot after subscription.
	return readDescriptions(
		ctx,
		watch.conn,
		openflow15.MultipartType_FlowMonitor,
		request,
		flowUpdateLength,
		func([]byte) error { return errFlowDescription },
	)
}

// Reconciliations run serially. A barrier orders the earlier flow notifications
// before the snapshot on this connection. A failed socket cannot serve a retry.
func (watch *tableWatch) checkpoint(ctx context.Context) (occupancy, error) {
	var empty occupancy
	barrier := openflow15.NewBarrierRequest()
	reply := make(chan occupancy, 1)
	watch.mu.Lock()
	watch.barrier = barrier.Xid
	watch.reply = reply
	watch.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = watch.conn.Close() })
	defer stop()
	if err := sendOpenFlow(ctx, watch.conn, barrier); err != nil {
		_ = watch.conn.Close()

		return empty, err
	}

	select {
	case <-ctx.Done():
		_ = watch.conn.Close()
		slog.ErrorContext(ctx, "OpenFlow monitor barrier did not complete", "err", ctx.Err())

		return empty, errors.Join(errMonitorDisconnected, ctx.Err())
	case <-watch.done:
		return empty, errMonitorDisconnected
	case result := <-reply:
		return result, nil
	}
}

func (watch *tableWatch) seed(generation uint64, tables [256]byte) {
	watch.mu.Lock()
	defer watch.mu.Unlock()
	if watch.state.generation != generation {
		return
	}

	// Include additions received while the controller read the initial snapshot.
	for i, used := range tables {
		watch.state.tables[i] |= used
	}

	watch.state.verified = true
}

func (watch *tableWatch) observe(header common.Header, frame []byte) error {
	switch header.Type {
	case openflow15.Type_Error:
		return errOpenFlowRejected
	case openflow15.Type_BarrierReply:
		watch.mu.Lock()
		defer watch.mu.Unlock()
		if watch.reply == nil || watch.barrier != header.Xid {
			return errOpenFlowHeader
		}

		watch.reply <- watch.state
		watch.reply = nil
	case openflow15.Type_MultiPartReply:
		return visitDescriptions(
			frame,
			openflow15.MultipartType_FlowMonitor,
			flowUpdateLength,
			watch.change,
		)
	}

	return nil
}

func (watch *tableWatch) change(record []byte) error {
	event := binary.BigEndian.Uint16(record[flowUpdateEvent:])
	// A pause or abbreviated event breaks continuity. Reconnect and start fresh.
	if event != openflow15.FME_ADDED && event != openflow15.FME_MODIFIED &&
		event != openflow15.FME_REMOVED {
		return errFlowDescription
	}

	if binary.BigEndian.Uint64(record[flowUpdateCookie:])&mwanFlowMask == mwanFlowCookie {
		return nil
	}

	if event == openflow15.FME_REMOVED && len(record) > flowUpdateReason {
		switch record[flowUpdateReason] {
		case flowRemovedIdleTimeout, flowRemovedHardTimeout, flowRemovedEviction:
			return nil
		}
	}

	if event != openflow15.FME_ADDED {
		watch.invalidate()

		return nil
	}

	_, wire, err := splitFlowFields(record[flowUpdateLength:])
	if err != nil {
		return err
	}

	if !bytes.Equal(wire, watch.previous) {
		var refs [256]byte
		if _, err := watch.parser.InspectActions(wire, false, &refs); err != nil {
			slog.Error("Inspecting watched flow actions failed", "bridge", watch.bridge, "err", err)

			return fmt.Errorf("inspect watched actions: %w", err)
		}

		if refs != [256]byte{} {
			watch.invalidate()

			return nil
		}

		watch.previous = append(watch.previous[:0], wire...)
	}

	table := record[flowUpdateTable]
	watch.mu.Lock()
	marked := watch.state.tables[table] == 0
	watch.state.tables[table] = 1
	if marked {
		watch.revision++
	}

	request := watch.request
	watch.mu.Unlock()
	if marked && request != nil {
		request("OpenFlow foreign table occupied")
	}

	return nil
}

func (watch *tableWatch) invalidate() {
	watch.mu.Lock()
	watch.state.generation++
	watch.state.verified = false
	clear(watch.state.tables[:])
	watch.revision++
	request := watch.request
	watch.mu.Unlock()
	if request != nil {
		request("OpenFlow foreign table occupancy changed")
	}
}
