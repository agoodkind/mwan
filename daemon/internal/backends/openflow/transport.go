package openflow

// OpenFlow installation verifies the bridge's datapath ID on the socket,
// then submits an ordered atomic bundle. A barrier lets the installer read
// errors from staged messages before it closes and commits the bundle.
//
//   open -> stage changes -> barrier -> close -> commit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"

	"antrea.io/libOpenflow/common"
	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"
)

const (
	flowHeaderLength = 8
	bundleID         = 1
	bundleFlags      = openflow15.BF_ATOMIC | openflow15.BF_ORDERED
)

var (
	errOpenFlowBridge   = errors.New("OpenFlow socket does not identify this bridge")
	errOpenFlowHeader   = errors.New("invalid OpenFlow 1.5 message header")
	errOpenFlowRejected = errors.New("OVS rejected an OpenFlow message")
	errOpenFlowBundle   = errors.New("unexpected OpenFlow bundle reply")
)

type openFlowRejectionError struct {
	xid        uint32
	kind, code uint16
}

func (rejection *openFlowRejectionError) Error() string {
	return fmt.Sprintf(
		"%s: type %d, code %d, transaction %d",
		errOpenFlowRejected,
		rejection.kind,
		rejection.code,
		rejection.xid,
	)
}

func (rejection *openFlowRejectionError) Unwrap() error {
	return errOpenFlowRejected
}

// IsRejectionError reports whether err indicates an OpenFlow error reply from
// the switch.
//
// What it does:
//  1. Checks whether err wraps errOpenFlowRejected.
//
// Example:
//
//	OFPET_BAD_REQUEST error -> true
func IsRejectionError(err error) bool {
	return errors.Is(err, errOpenFlowRejected)
}

// CheckBridge validates the OpenFlow 1.5 handshake and datapath ID on conn,
// marking any table indices >= NumTables as reserved.
//
// What it does:
//  1. Sends OpenFlow 1.5 hello and features requests.
//  2. Verifies the bridge datapath ID and reserves tables
//     beyond the switch table count.
//
// Example:
//
//	bridge matching bridgeID -> nil error
func CheckBridge(
	ctx context.Context,
	conn net.Conn,
	bridgeID string,
	reserved *[256]byte,
) error {
	return checkOpenFlowBridge(ctx, conn, bridgeID, reserved)
}

// ApplyBundle commits flows and groups to conn in an ordered atomic OpenFlow
// 1.5 bundle.
//
// What it does:
//  1. Sends flows and groups over conn inside an atomic
//     OpenFlow 1.5 bundle.
//  2. Maps any switch rejection back to ruleNames.
//
// Example:
//
//	valid bundle of 2 flows -> nil error
func ApplyBundle(
	ctx context.Context,
	conn net.Conn,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	ruleNames map[uint64]string,
) error {
	return replaceEntries(ctx, conn, flows, groups, ruleNames)
}

func checkOpenFlowBridge(
	ctx context.Context,
	conn net.Conn,
	bridgeID string,
	reserved *[256]byte,
) error {
	hello := openflow15.NewOfp15Header()
	hello.Type = openflow15.Type_Hello
	if err := sendOpenFlow(ctx, conn, &hello); err != nil {
		return err
	}

	if _, err := receiveOpenFlow(ctx, conn, openflow15.Type_Hello, 0, nil); err != nil {
		return err
	}

	request := openflow15.NewFeaturesRequest()
	if err := sendOpenFlow(ctx, conn, request); err != nil {
		return err
	}

	frame, err := receiveOpenFlow(ctx, conn, openflow15.Type_FeaturesReply, request.Xid, nil)
	if err != nil {
		return err
	}

	features := openflow15.NewFeaturesReply()
	if len(frame) < int(features.Len()) {
		return errOpenFlowHeader
	}

	if err := features.UnmarshalBinary(frame); err != nil {
		slog.ErrorContext(ctx, "OpenFlow features reply could not be read", "err", err)

		return fmt.Errorf("decode OpenFlow features: %w", err)
	}

	if !strings.EqualFold(hex.EncodeToString(features.DPID), bridgeID) {
		return fmt.Errorf(
			"%w: expected %s, received %s",
			errOpenFlowBridge,
			bridgeID,
			features.DPID,
		)
	}

	for table := int(features.NumTables); table < len(reserved); table++ {
		reserved[table] = 1
	}

	return nil
}

func replaceEntries(
	ctx context.Context,
	conn net.Conn,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	ruleNames map[uint64]string,
) error {
	if err := exchangeBundleControl(
		ctx,
		conn,
		openflow15.BCT_OPEN_REQUEST,
		openflow15.BCT_OPEN_REPLY,
	); err != nil {
		return bundleError(ctx, "open", err, nil, nil)
	}

	staged := make(map[uint32]util.Message, len(flows)+len(groups))
	phase := "stage"
	rejected, err := stageBundle(ctx, conn, flows, groups, staged)
	if err == nil && len(rejected) == 0 {
		phase = "close"
		err = exchangeBundleControl(
			ctx,
			conn,
			openflow15.BCT_CLOSE_REQUEST,
			openflow15.BCT_CLOSE_REPLY,
		)
	}

	if err != nil || len(rejected) > 0 {
		for index, stageErr := range rejected {
			rejected[index] = bundleError(ctx, "stage", stageErr, staged, ruleNames)
		}

		if err != nil {
			rejected = append(rejected, bundleError(ctx, phase, err, staged, ruleNames))
		}

		rejection := errors.Join(rejected...)
		// Closing this connection discards its pending bundle if OVS cannot confirm a discard.
		if errors.Is(rejection, errOpenFlowRejected) {
			discardErr := exchangeBundleControl(
				ctx,
				conn,
				openflow15.BCT_DISCARD_REQUEST,
				openflow15.BCT_DISCARD_REPLY,
			)
			if discardErr != nil {
				failure := fmt.Errorf("OpenFlow bundle %d discard: %w", bundleID, discardErr)
				slog.WarnContext(ctx, "OpenFlow bundle discard failed", "err", failure)

				return errors.Join(rejection, failure)
			}
		}

		return rejection
	}

	if err := exchangeBundleControl(
		ctx,
		conn,
		openflow15.BCT_COMMIT_REQUEST,
		openflow15.BCT_COMMIT_REPLY,
	); err != nil {
		return bundleError(ctx, "commit", err, staged, ruleNames)
	}

	return nil
}

func isFlowDelete(flow *openflow15.FlowMod) bool {
	return flow.Command == openflow15.FC_DELETE || flow.Command == openflow15.FC_DELETE_STRICT
}

func stageBundleEntries(
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	add func(uint32, util.Message) error,
) error {
	for _, flow := range flows {
		if isFlowDelete(flow) {
			if err := add(flow.Xid, flow); err != nil {
				return err
			}
		}
	}

	for _, group := range groups {
		if group.Command != openflow15.OFPGC_DELETE {
			if err := add(group.Xid, group); err != nil {
				return err
			}
		}
	}

	for _, flow := range flows {
		if !isFlowDelete(flow) {
			if err := add(flow.Xid, flow); err != nil {
				return err
			}
		}
	}

	for _, group := range groups {
		if group.Command == openflow15.OFPGC_DELETE {
			if err := add(group.Xid, group); err != nil {
				return err
			}
		}
	}

	return nil
}

func stageBundle(
	ctx context.Context,
	conn net.Conn,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	staged map[uint32]util.Message,
) ([]error, error) {
	add := func(xid uint32, message util.Message) error {
		entry := openflow15.NewBndleAdd(bundleID, bundleFlags)
		entry.Xid, entry.Message = xid, message
		if err := sendOpenFlow(ctx, conn, entry); err != nil {
			return err
		}

		staged[xid] = message

		return nil
	}

	if err := stageBundleEntries(flows, groups, add); err != nil {
		return nil, err
	}

	// The barrier reply follows all failures for the staged entries.
	barrier := openflow15.NewBarrierRequest()
	if err := sendOpenFlow(ctx, conn, barrier); err != nil {
		return nil, err
	}

	var rejected []error
	_, err := receiveOpenFlow(
		ctx,
		conn,
		openflow15.Type_BarrierReply,
		barrier.Xid,
		func(rejection *openFlowRejectionError) bool {
			if rejection.xid == barrier.Xid {
				return false
			}

			rejected = append(rejected, rejection)

			return true
		},
	)

	return rejected, err
}

func bundleError(
	ctx context.Context,
	phase string,
	err error,
	staged map[uint32]util.Message,
	ruleNames map[uint64]string,
) error {
	detail := fmt.Sprintf("OpenFlow bundle %d %s", bundleID, phase)

	if rejection, found := errors.AsType[*openFlowRejectionError](err); found {
		switch entry := staged[rejection.xid].(type) {
		case *openflow15.FlowMod:
			detail += " for " + flowLabel(entry, ruleNames)
		case *openflow15.GroupMod:
			detail += fmt.Sprintf(" for group %d", entry.GroupId&maxGroupID)
		}
	}

	failure := fmt.Errorf("%s: %w", detail, err)
	slog.ErrorContext(ctx, "OpenFlow bundle failed", "err", failure)

	return failure
}

func flowLabel(flow *openflow15.FlowMod, ruleNames map[uint64]string) string {
	if flow.Command == openflow15.FC_DELETE {
		return "delete managed flows"
	}

	if name, found := ruleNames[flow.Cookie]; found {
		return fmt.Sprintf("rule %q", name)
	}

	return fmt.Sprintf("generated flow in table %d", flow.TableId)
}

func exchangeBundleControl(ctx context.Context, conn net.Conn, request, reply uint16) error {
	control := openflow15.NewBundleCtrl(bundleID, request, bundleFlags)
	if err := sendOpenFlow(ctx, conn, control); err != nil {
		return err
	}

	var skipRejection func(*openFlowRejectionError) bool
	if request == openflow15.BCT_DISCARD_REQUEST {
		skipRejection = func(rejection *openFlowRejectionError) bool {
			return rejection.xid != control.Xid
		}
	}

	frame, err := receiveOpenFlow(
		ctx,
		conn,
		openflow15.Type_BundleControl,
		control.Xid,
		skipRejection,
	)
	if err != nil {
		return err
	}

	response := new(openflow15.BundleCtrl)
	if len(frame) < int(response.Len()) {
		return errOpenFlowHeader
	}

	if err := response.UnmarshalBinary(frame); err != nil {
		slog.ErrorContext(ctx, "OpenFlow bundle reply could not be read", "err", err)

		return fmt.Errorf("decode OpenFlow bundle reply: %w", err)
	}

	if response.Type != reply || response.BundleId != bundleID {
		return fmt.Errorf(
			"%w: bundle %d, type %d",
			errOpenFlowBundle,
			response.BundleId,
			response.Type,
		)
	}

	return nil
}

func sendOpenFlow(ctx context.Context, conn net.Conn, message util.Message) error {
	frame, err := message.MarshalBinary()
	if err != nil {
		slog.ErrorContext(ctx, "OpenFlow message encoding failed", "err", err)

		return fmt.Errorf("encode OpenFlow message: %w", err)
	}

	return writeOpenFlow(ctx, conn, frame)
}

// Canceling a persistent connection closes its socket to interrupt pending I/O.
func canceledOpenFlowIO(ctx context.Context, err error) bool {
	if !errors.Is(ctx.Err(), context.Canceled) || !errors.Is(err, net.ErrClosed) {
		return false
	}

	slog.DebugContext(ctx, "OpenFlow socket closed after cancellation", "err", err)

	return true
}

func writeOpenFlow(ctx context.Context, conn net.Conn, frame []byte) error {
	if err := ctx.Err(); err != nil {
		slog.DebugContext(ctx, "OpenFlow write canceled", "err", err)

		return fmt.Errorf("write OpenFlow message: %w", err)
	}

	if _, err := conn.Write(frame); err != nil {
		if !canceledOpenFlowIO(ctx, err) {
			slog.ErrorContext(ctx, "OpenFlow write failed", "err", err)
		}

		return fmt.Errorf("write OpenFlow message: %w", err)
	}

	return nil
}

func receiveOpenFlow(
	ctx context.Context,
	conn net.Conn,
	messageType uint8,
	xid uint32,
	skipRejection func(*openFlowRejectionError) bool,
) ([]byte, error) {
	for {
		header, frame, err := readOpenFlow(ctx, conn)
		if err != nil {
			return nil, err
		}

		switch header.Type {
		case openflow15.Type_Error:
			rejection := openflow15.NewErrorMsg()
			if err := rejection.UnmarshalBinary(frame); err != nil {
				slog.ErrorContext(ctx, "OpenFlow rejection could not be read", "err", err)

				return nil, fmt.Errorf("decode OpenFlow error: %w", err)
			}

			failure := &openFlowRejectionError{
				xid:  header.Xid,
				kind: rejection.Type,
				code: rejection.Code,
			}
			if skipRejection != nil && skipRejection(failure) {
				continue
			}

			return nil, failure
		case openflow15.Type_EchoRequest:
			frame[1] = openflow15.Type_EchoReply
			if err := writeOpenFlow(ctx, conn, frame); err != nil {
				return nil, err
			}
		case messageType:
			if xid == 0 || header.Xid == xid {
				return frame, nil
			}
		}
	}
}

func readOpenFlow(ctx context.Context, conn net.Conn) (common.Header, []byte, error) {
	var header common.Header
	var encoded [flowHeaderLength]byte
	if _, err := io.ReadFull(conn, encoded[:]); err != nil {
		if !canceledOpenFlowIO(ctx, err) {
			slog.ErrorContext(ctx, "OpenFlow header read failed", "err", err)
		}

		return header, nil, fmt.Errorf("read OpenFlow header: %w", err)
	}

	if err := header.UnmarshalBinary(encoded[:]); err != nil {
		slog.ErrorContext(ctx, "OpenFlow header could not be read", "err", err)

		return header, nil, fmt.Errorf("decode OpenFlow header: %w", err)
	}

	if header.Version != openflow15.VERSION || header.Length < flowHeaderLength {
		return header, nil, fmt.Errorf(
			"%w: version %d, length %d",
			errOpenFlowHeader,
			header.Version,
			header.Length,
		)
	}

	frame := make([]byte, header.Length)
	copy(frame, encoded[:])
	if _, err := io.ReadFull(conn, frame[flowHeaderLength:]); err != nil {
		if !canceledOpenFlowIO(ctx, err) {
			slog.ErrorContext(ctx, "OpenFlow message read failed", "err", err)
		}

		return header, nil, fmt.Errorf("read OpenFlow message: %w", err)
	}

	return header, frame, nil
}
