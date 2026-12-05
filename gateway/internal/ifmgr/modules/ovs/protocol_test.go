package ovs

// An in-memory switch checks bundle order and replies with OpenFlow
// rejections. A rejected entry identifies its rule or group. A rejected
// commit request identifies the bundle.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

func TestBundleRejectionIdentifiesOperation(t *testing.T) {
	for _, test := range []struct {
		name, phase  string
		want         string
		rejectGroup  bool
		failDiscard  bool
		groupOnly    bool
		controlError bool
	}{
		{name: "stage rule", phase: "stage", want: `stage for rule "egress"`},
		{
			name:        "two staged rejections",
			phase:       "stage",
			want:        `stage for rule "egress"`,
			rejectGroup: true,
		},
		{
			name:        "stage and discard",
			phase:       "stage",
			want:        `stage for rule "egress"`,
			failDiscard: true,
		},
		{name: "commit group", phase: "commit", want: "commit for group 7", groupOnly: true},
		{name: "commit request", phase: "commit", want: "bundle 1 commit:", controlError: true},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				ctx := t.Context()
				rule := ovsconfig.Flow{Name: "egress"}
				names, err := ovsconfig.RuleCookies([]ovsconfig.Flow{rule})
				if err != nil {
					t.Fatal(err)
				}

				remove := openflow15.NewFlowMod()
				remove.Command = openflow15.FC_DELETE
				flow := openflow15.NewFlowMod()
				flow.Cookie = rule.Cookie()
				group := openflow15.NewGroupMod()
				group.GroupId = groupNamespace | 7

				var flows []*openflow15.FlowMod
				xids := []uint32{group.Xid}
				if !test.groupOnly {
					flows = []*openflow15.FlowMod{remove, flow}
					xids = []uint32{remove.Xid, group.Xid, flow.Xid}
				}

				wantXid := flow.Xid
				if test.phase == "commit" {
					wantXid = group.Xid
				}

				conn := scriptedOpenFlow(
					t,
					func(peer net.Conn) error {
						barrierXid, err := readStagedBundle(ctx, peer, xids)
						if err != nil {
							return err
						}

						if test.phase == "stage" {
							rejected := []uint32{flow.Xid}
							if test.rejectGroup {
								rejected = append(rejected, group.Xid)
							}

							return rejectStagedBundle(
								ctx,
								peer,
								rejected,
								barrierXid,
								test.failDiscard,
							)
						}

						barrier := openflow15.NewBarrierReply()
						barrier.Xid = barrierXid
						if err := sendOpenFlow(ctx, peer, barrier); err != nil {
							return err
						}

						closeRequest, err := readBundleControl(
							ctx,
							peer,
							openflow15.BCT_CLOSE_REQUEST,
						)
						if err != nil {
							return err
						}

						if err := replyBundleControl(
							ctx,
							peer,
							closeRequest,
							openflow15.BCT_CLOSE_REPLY,
						); err != nil {
							return err
						}

						commit, err := readBundleControl(ctx, peer, openflow15.BCT_COMMIT_REQUEST)
						if err != nil {
							return err
						}

						if test.controlError {
							return rejectBundleMessage(ctx, peer, commit.Xid)
						}

						return rejectBundleMessage(ctx, peer, group.Xid)
					},
				)

				err = replaceEntries(ctx, conn, flows, []*openflow15.GroupMod{group}, names)
				rejection, found := errors.AsType[*openFlowRejectionError](err)
				if !errors.Is(err, errOpenFlowRejected) || !found ||
					rejection.kind != openflow15.ET_BUNDLE_FAILED || rejection.code != 1 ||
					!strings.Contains(err.Error(), test.want) {
					t.Fatalf(
						"expected a typed OpenFlow rejection containing %q, got %v",
						test.want,
						err,
					)
				}

				if !test.controlError && rejection.xid != wantXid {
					t.Errorf("rejection transaction = %d, want %d", rejection.xid, wantXid)
				}

				if test.rejectGroup && !strings.Contains(err.Error(), "stage for group 7") {
					t.Errorf("expected a stage rejection for group 7, got %v", err)
				}

				if failed := strings.Contains(
					err.Error(),
					"bundle 1 discard:",
				); failed != test.failDiscard {
					t.Errorf(
						"discard error reported = %t, want %t: %v",
						failed,
						test.failDiscard,
						err,
					)
				}
			},
		)
	}
}

func rejectStagedBundle(
	ctx context.Context,
	peer net.Conn,
	rejected []uint32,
	barrierXid uint32,
	failDiscard bool,
) error {
	// A switch can send queued errors while it receives a control request.
	sent := make(chan error, 1)
	go func() {
		for _, xid := range rejected {
			if err := rejectBundleMessage(ctx, peer, xid); err != nil {
				sent <- err

				return
			}
		}

		barrier := openflow15.NewBarrierReply()
		barrier.Xid = barrierXid
		sent <- sendOpenFlow(ctx, peer, barrier)
	}()

	discard, err := readBundleControl(ctx, peer, openflow15.BCT_DISCARD_REQUEST)
	if err != nil {
		return err
	}

	if err := <-sent; err != nil {
		return err
	}

	if failDiscard {
		return rejectBundleMessage(ctx, peer, discard.Xid)
	}

	return replyBundleControl(ctx, peer, discard, openflow15.BCT_DISCARD_REPLY)
}

func readStagedBundle(ctx context.Context, conn net.Conn, xids []uint32) (uint32, error) {
	request, err := readBundleControl(ctx, conn, openflow15.BCT_OPEN_REQUEST)
	if err != nil {
		return 0, err
	}

	if err := replyBundleControl(ctx, conn, request, openflow15.BCT_OPEN_REPLY); err != nil {
		return 0, err
	}

	for _, xid := range xids {
		header, frame, err := readOpenFlow(ctx, conn)
		if err != nil {
			return 0, err
		}

		if header.Type != openflow15.Type_BundleAddMessage || header.Xid != xid ||
			len(frame) < bundleOverhead+flowHeaderLength ||
			binary.BigEndian.Uint32(frame[flowHeaderLength:]) != bundleID ||
			binary.BigEndian.Uint16(frame[bundleOverhead-2:]) != bundleFlags ||
			binary.BigEndian.Uint32(frame[bundleOverhead+4:]) != xid {
			return 0, fmt.Errorf(
				"%w: staged entry for transaction %d, got %x",
				errTestOpenFlow,
				xid,
				frame,
			)
		}
	}

	barrier, _, err := readOpenFlow(ctx, conn)
	if err != nil {
		return 0, err
	}

	if barrier.Type != openflow15.Type_BarrierRequest {
		return 0, fmt.Errorf(
			"%w: expected barrier after staging, got %d",
			errTestOpenFlow,
			barrier.Type,
		)
	}

	return barrier.Xid, nil
}

func readBundleControl(
	ctx context.Context,
	conn net.Conn,
	kind uint16,
) (*openflow15.BundleCtrl, error) {
	header, frame, err := readOpenFlow(ctx, conn)
	if err != nil {
		return nil, err
	}

	request := new(openflow15.BundleCtrl)
	if header.Type != openflow15.Type_BundleControl || len(frame) < int(request.Len()) {
		return nil, fmt.Errorf(
			"%w: expected bundle control %d, got %x",
			errTestOpenFlow,
			kind,
			frame,
		)
	}

	if err := request.UnmarshalBinary(frame); err != nil {
		return nil, err
	}

	if request.Type != kind || request.BundleId != bundleID || request.Flags != bundleFlags {
		return nil, fmt.Errorf(
			"%w: expected bundle control %d, got %+v",
			errTestOpenFlow,
			kind,
			request,
		)
	}

	return request, nil
}

func replyBundleControl(
	ctx context.Context,
	conn net.Conn,
	request *openflow15.BundleCtrl,
	kind uint16,
) error {
	reply := openflow15.NewBundleCtrl(request.BundleId, kind, request.Flags)
	reply.Xid = request.Xid

	return sendOpenFlow(ctx, conn, reply)
}

func rejectBundleMessage(ctx context.Context, conn net.Conn, xid uint32) error {
	reply := openflow15.NewErrorMsg()
	reply.Xid = xid
	reply.Type = openflow15.ET_BUNDLE_FAILED
	reply.Code = 1

	return sendOpenFlow(ctx, conn, reply)
}
