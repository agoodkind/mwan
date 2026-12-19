package ovs

// A scripted OpenFlow peer checks which flow descriptions the installer
// requests. A loose reply can include several rules for the same port, while
// only an exact table, priority, and match can replace a foreign rule.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"antrea.io/libOpenflow/common"
	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"
)

var errTestOpenFlow = errors.New("unexpected OpenFlow test request")

func TestManagedFlowReadUsesCookieNamespace(t *testing.T) {
	ctx := t.Context()
	flow := openflow15.NewFlowDesc()
	flow.TableId, flow.Priority, flow.Cookie = 8, 25, mwanFlowCookie|10

	conn := scriptedOpenFlow(
		t,
		func(peer net.Conn) error {
			xid, filter, err := receiveFlowFilter(ctx, peer)
			if err != nil {
				return err
			}

			if filter.TableId != openflow15.OFPTT_ALL ||
				filter.Cookie != mwanFlowCookie || filter.CookieMask != mwanFlowMask ||
				len(filter.Match.Fields) != 0 ||
				filter.OutGroup != openflow15.OFPG_ANY || filter.OutPort != openflow15.P_ANY {
				return fmt.Errorf("%w: managed flow filter %+v", errTestOpenFlow, filter)
			}

			return sendFlowDescriptions(ctx, peer, xid, flow)
		},
	)

	current, err := readManagedFlows(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}

	identity := flowIdentity{table: flow.TableId, priority: flow.Priority}
	if len(current) != 1 || current[identity].cookie != flow.Cookie {
		t.Fatalf("managed flows = %+v, want cookie %#x at %+v", current, flow.Cookie, identity)
	}
}

func TestForeignFlowChecksExactIdentity(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(
			fmt.Sprintf("conflict=%t", conflict),
			func(t *testing.T) {
				ctx := t.Context()
				unchanged := openflow15.NewFlowMod()
				unchanged.TableId, unchanged.Priority, unchanged.Cookie = 3, 12, mwanFlowCookie|1
				current := map[flowIdentity]flowContents{
					{table: unchanged.TableId, priority: unchanged.Priority}: {
						cookie: unchanged.Cookie,
					},
				}
				candidate := openflow15.NewFlowMod()
				candidate.TableId, candidate.Priority, candidate.Cookie = 9, 18, mwanFlowCookie|2
				candidate.Match.AddField(*openflow15.NewInPortField(7))

				conn := scriptedOpenFlow(
					t,
					func(peer net.Conn) error {
						xid, filter, err := receiveFlowFilter(ctx, peer)
						if err != nil {
							return err
						}

						match, err := filter.Match.MarshalBinary()
						if err != nil {
							return err
						}

						expected, err := candidate.Match.MarshalBinary()
						if err != nil {
							return err
						}

						if filter.TableId != candidate.TableId || filter.Cookie != 0 ||
							filter.CookieMask != 0 || !bytes.Equal(match, expected) {
							return fmt.Errorf(
								"%w: prospective flow filter %+v",
								errTestOpenFlow,
								filter,
							)
						}

						otherPriority := testFlowDesc(candidate, 42)
						otherPriority.Priority++
						narrowerMatch := testFlowDesc(candidate, 43)
						narrowerMatch.Match = *openflow15.NewMatch()
						narrowerMatch.Match.AddField(*openflow15.NewInPortField(7))
						narrowerMatch.Match.AddField(*openflow15.NewEthTypeField(0x0800))
						reply := []util.Message{otherPriority, narrowerMatch}
						if conflict {
							reply = append(reply, testFlowDesc(candidate, 44))
						}

						return sendFlowDescriptions(ctx, peer, xid, reply...)
					},
				)

				err := checkForeignFlowConflicts(
					ctx,
					conn,
					current,
					[]*openflow15.FlowMod{unchanged, candidate},
				)
				if conflict {
					if !errors.Is(err, errForeignFlow) {
						t.Fatalf("expected a foreign flow conflict, got %v", err)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}
			},
		)
	}
}

func TestGroupDeletionReadsReferencesToTheRemovedGroup(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(
			fmt.Sprintf("foreign=%t", foreign),
			func(t *testing.T) {
				ctx := t.Context()
				modify := openflow15.NewGroupMod()
				modify.Command, modify.GroupId = openflow15.OFPGC_MODIFY, groupNamespace|3
				remove := openflow15.NewGroupMod()
				remove.Command, remove.GroupId = openflow15.OFPGC_DELETE, groupNamespace|4

				conn := scriptedOpenFlow(
					t,
					func(peer net.Conn) error {
						xid, filter, err := receiveFlowFilter(ctx, peer)
						if err != nil {
							return err
						}

						if filter.OutGroup != remove.GroupId ||
							filter.OutPort != openflow15.P_ANY ||
							filter.TableId != openflow15.OFPTT_ALL ||
							filter.Cookie != 0 ||
							filter.CookieMask != 0 ||
							len(filter.Match.Fields) != 0 {
							return fmt.Errorf(
								"%w: group reference filter %+v",
								errTestOpenFlow,
								filter,
							)
						}

						managed := openflow15.NewFlowDesc()
						managed.Cookie = mwanFlowCookie | 9
						if !foreign {
							return sendFlowDescriptions(ctx, peer, xid, managed)
						}

						other := openflow15.NewFlowDesc()
						other.TableId, other.Priority, other.Cookie = 17, 90, 0x91

						return sendFlowDescriptions(ctx, peer, xid, managed, other)
					},
				)

				err := checkGroupDeletionReferences(
					ctx,
					conn,
					nil,
					[]*openflow15.GroupMod{modify, remove},
					nil,
				)
				if foreign {
					if !errors.Is(err, errReferencedGroup) ||
						!strings.Contains(
							err.Error(),
							"group 4, foreign flow in table 17 with priority 90 and cookie 0x91",
						) {
						t.Fatalf(
							"expected the group deletion to identify the foreign flow, got %v",
							err,
						)
					}

					return
				}

				if err != nil {
					t.Fatalf(
						"expected the group deletion to allow removal of a managed flow, got %v",
						err,
					)
				}
			},
		)
	}
}

func scriptedOpenFlow(t *testing.T, serve func(net.Conn) error) net.Conn {
	t.Helper()

	conn, peer := net.Pipe()
	result := make(chan error, 1)
	go func() {
		defer peer.Close()

		result <- serve(peer)
	}()

	t.Cleanup(func() {
		conn.Close()

		if err := <-result; err != nil {
			t.Errorf("OpenFlow peer: %v", err)
		}
	})

	return conn
}

func receiveFlowFilter(
	ctx context.Context,
	conn net.Conn,
) (uint32, *openflow15.FlowStatsRequest, error) {
	header, frame, err := readOpenFlow(ctx, conn)
	if err != nil {
		return 0, nil, err
	}

	filter := openflow15.NewFlowStatsRequest()
	if header.Type != openflow15.Type_MultiPartRequest ||
		len(frame) < multipartHeaderLength+int(filter.Len()) ||
		binary.BigEndian.Uint16(frame[flowHeaderLength:]) != openflow15.MultipartType_FlowDesc {
		return 0, nil, fmt.Errorf("%w: expected FLOW_DESC, got %x", errTestOpenFlow, frame)
	}

	if err := filter.UnmarshalBinary(frame[multipartHeaderLength:]); err != nil {
		return 0, nil, err
	}

	return header.Xid, filter, nil
}

func testFlowDesc(flow *openflow15.FlowMod, cookie uint64) *openflow15.FlowDesc {
	desc := openflow15.NewFlowDesc()
	desc.TableId, desc.Priority, desc.Cookie = flow.TableId, flow.Priority, cookie
	desc.Match = flow.Match

	return desc
}

func sendFlowDescriptions(
	ctx context.Context,
	conn net.Conn,
	xid uint32,
	descriptions ...util.Message,
) error {
	reply := &openflow15.MultipartReply{
		Header: common.Header{
			Version: openflow15.VERSION,
			Type:    openflow15.Type_MultiPartReply,
			Xid:     xid,
		},
		Type: openflow15.MultipartType_FlowDesc,
		Body: descriptions,
	}

	return sendOpenFlow(ctx, conn, reply)
}
