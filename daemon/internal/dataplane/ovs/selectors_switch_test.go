package ovs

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
	"github.com/ovn-kubernetes/libovsdb/client"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/daemon/internal/backends/libovs"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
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

	identity := openflow.NewFlowIdentity(flow.TableId, flow.Priority, "")
	if len(current) != 1 || current[identity].Cookie() != flow.Cookie {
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
					openflow.NewFlowIdentity(
						unchanged.TableId,
						unchanged.Priority,
						"",
					): openflow.NewFlowContents(
						unchanged.Cookie,
						"",
					),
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

type readinessDatabase struct {
	client.Client
	settings map[string]string
}

func (db readinessDatabase) List(_ context.Context, result any) error {
	rows := result.(*[]switchRow)
	*rows = []switchRow{
		{DatapathTypes: []string{"netdev", "doca"}, OtherConfig: db.settings},
	}

	return nil
}

func TestReadSwitchDOCAReadiness(t *testing.T) {
	const udpKey = "hw-offload-ct-unidir-udp-enabled"
	const ipv6CTKey = "hw-offload-ct-ipv6-enabled"

	physicalPortErr := errors.New("physical port required")
	runtimeMultiportErr := errors.New("runtime multiport check failed")

	for _, test := range []struct {
		name         string
		datapath     string
		offload      string
		udp          string
		docaInit     string
		hwOffload    string
		ipv6CT       string
		multiportErr error
		want         error
		wantKey      string
		wantCheck    bool
	}{
		{
			name:      "datapath accepts mixed case UDP true",
			datapath:  "doca",
			offload:   "none",
			udp:       "True",
			docaInit:  "true",
			hwOffload: "true",
			ipv6CT:    "true",
			wantCheck: true,
		},
		{
			name:      "offload accepts uppercase UDP true",
			datapath:  "netdev",
			offload:   "doca",
			udp:       "TRUE",
			docaInit:  "true",
			hwOffload: "true",
			ipv6CT:    "true",
			wantCheck: true,
		},
		{
			name:      "datapath accepts false UDP and mixed case required values",
			datapath:  "doca",
			offload:   "none",
			udp:       "False",
			docaInit:  "True",
			hwOffload: "TRUE",
			ipv6CT:    "True",
			wantCheck: true,
		},
		{
			name:      "offload accepts absent UDP",
			datapath:  "netdev",
			offload:   "doca",
			docaInit:  "true",
			hwOffload: "true",
			ipv6CT:    "TRUE",
			wantCheck: true,
		},
		{
			name:      "datapath requires doca-init",
			datapath:  "doca",
			offload:   "none",
			docaInit:  "FALSE",
			hwOffload: "true",
			ipv6CT:    "true",
			want:      errDOCASettings,
			wantKey:   "doca-init",
		},
		{
			name:     "offload requires hw-offload",
			datapath: "netdev",
			offload:  "doca",
			docaInit: "true",
			ipv6CT:   "true",
			want:     errDOCASettings,
			wantKey:  "hw-offload",
		},
		{
			name:      "Go-only required truth spelling fails",
			datapath:  "doca",
			offload:   "doca",
			docaInit:  "true",
			hwOffload: "t",
			ipv6CT:    "true",
			want:      errDOCASettings,
			wantKey:   "hw-offload",
		},
		{
			name:      "datapath requires hw-offload-ct-ipv6-enabled",
			datapath:  "doca",
			offload:   "none",
			docaInit:  "true",
			hwOffload: "true",
			want:      errDOCASettings,
			wantKey:   ipv6CTKey,
		},
		{
			name:      "offload rejects false hw-offload-ct-ipv6-enabled",
			datapath:  "netdev",
			offload:   "doca",
			docaInit:  "true",
			hwOffload: "true",
			ipv6CT:    "FALSE",
			want:      errDOCASettings,
			wantKey:   ipv6CTKey,
		},
		{
			name:      "Go-only IPv6 CT truth spelling fails",
			datapath:  "doca",
			offload:   "doca",
			docaInit:  "true",
			hwOffload: "true",
			ipv6CT:    "t",
			want:      errDOCASettings,
			wantKey:   ipv6CTKey,
		},
		{
			name:         "datapath requires a physical port",
			datapath:     "doca",
			offload:      "none",
			docaInit:     "true",
			hwOffload:    "true",
			ipv6CT:       "true",
			multiportErr: physicalPortErr,
			want:         physicalPortErr,
			wantCheck:    true,
		},
		{
			name:         "offload requires runtime multiport",
			datapath:     "netdev",
			offload:      "doca",
			docaInit:     "true",
			hwOffload:    "true",
			ipv6CT:       "true",
			multiportErr: runtimeMultiportErr,
			want:         runtimeMultiportErr,
			wantCheck:    true,
		},
		{
			name:         "both selectors require runtime multiport",
			datapath:     "doca",
			offload:      "doca",
			docaInit:     "true",
			hwOffload:    "true",
			ipv6CT:       "true",
			multiportErr: runtimeMultiportErr,
			want:         runtimeMultiportErr,
			wantCheck:    true,
		},
		{
			name:         "datapath requires runtime multiport",
			datapath:     "doca",
			offload:      "none",
			docaInit:     "true",
			hwOffload:    "true",
			ipv6CT:       "true",
			multiportErr: runtimeMultiportErr,
			want:         runtimeMultiportErr,
			wantCheck:    true,
		},
		{
			name:     "software skips DOCA requirements",
			datapath: "netdev",
			offload:  "none",
			udp:      "true",
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				settings := make(map[string]string)

				for key, value := range map[string]string{
					udpKey:       test.udp,
					"doca-init":  test.docaInit,
					"hw-offload": test.hwOffload,
					ipv6CTKey:    test.ipv6CT,
				} {
					if value != "" {
						settings[key] = value
					}
				}

				database := databaseClient{Client: readinessDatabase{settings: settings}}
				config := ovsconfig.Config{DatapathType: test.datapath, Offload: test.offload}
				checked := false
				_, err := readSwitch(
					t.Context(),
					database,
					config,
					func(context.Context, []ovsconfig.Port) error {
						checked = true

						return test.multiportErr
					},
				)
				if !errors.Is(err, test.want) {
					t.Fatalf("switch readiness: got %v, want %v", err, test.want)
				}

				if test.wantKey != "" && !strings.Contains(err.Error(), test.wantKey+"=true") {
					t.Errorf("switch readiness error does not identify %s: %v", test.wantKey, err)
				}

				if checked != test.wantCheck {
					t.Errorf("called multiport check = %t, want %t", checked, test.wantCheck)
				}
			},
		)
	}
}

func TestTranslationReadback(t *testing.T) {
	ctx := t.Context()
	conn := scriptedOpenFlow(
		t,
		func(peer net.Conn) error {
			header, frame, err := readOpenFlow(ctx, peer)
			if err != nil {
				return err
			}

			request := openflow15.NewFlowMonitorRequest(1)
			if header.Type != openflow15.Type_MultiPartRequest ||
				len(frame) < multipartHeaderLength+int(request.Len()) ||
				binary.BigEndian.Uint16(
					frame[flowHeaderLength:],
				) != openflow15.MultipartType_FlowMonitor {
				return fmt.Errorf("%w: expected FLOW_MONITOR, got %x", errTestOpenFlow, frame)
			}

			if err := request.UnmarshalBinary(frame[multipartHeaderLength:]); err != nil {
				return err
			}

			const required = openflow15.FMF_INITIAL | openflow15.FMF_INSTRUCTIONS

			if request.TableId != openflow15.OFPTT_ALL || request.Flags&required != required ||
				request.OutPort != openflow15.P_ANY || request.OutGroup != openflow15.OFPG_ANY {
				return fmt.Errorf("%w: incomplete NPTv6 snapshot: %+v", errTestOpenFlow, request)
			}

			learned := openflow15.NewFlowUpdateFull(openflow15.FME_INITIAL)
			learned.TableId, learned.Priority = 6, 100
			managed := openflow15.NewFlowUpdateFull(openflow15.FME_INITIAL)
			managed.Cookie = mwanFlowCookie | 1
			conflict := openflow15.NewFlowUpdateFull(openflow15.FME_INITIAL)
			conflict.TableId, conflict.Priority = 1, 50

			reply := new(openflow15.MultipartReply)
			reply.Header = openflow15.NewOfp15Header()
			reply.Header.Type = openflow15.Type_MultiPartReply
			reply.Xid = header.Xid
			reply.Type = openflow15.MultipartType_FlowMonitor
			reply.Body = []util.Message{learned, managed, conflict}

			return sendOpenFlow(ctx, peer, reply)
		},
	)

	var installed installedEntries
	rules := []ovsconfig.Flow{{Table: 1, Priority: 50}}
	if err := installed.ReadTranslationFlows(ctx, libovs.New(), conn, rules); err != nil {
		t.Fatal(err)
	}

	if installed.References()[6] == 0 || len(installed.Flows()) != 2 {
		t.Fatalf(
			"expected to reserve the learned table without retaining its matches: %+v",
			installed,
		)
	}

	wanted := openflow15.NewFlowMod()
	wanted.TableId, wanted.Priority, wanted.Cookie = 0, 0, mwanFlowCookie|1
	if same, err := rulesMatch(
		installed.Flows(),
		[]*openflow15.FlowMod{wanted},
	); err != nil ||
		!same {
		t.Fatalf("unchanged managed rule: match=%t, error=%v", same, err)
	}

	wanted.TableId, wanted.Priority = 1, 50
	if _, err := rulesMatch(
		installed.Flows(),
		[]*openflow15.FlowMod{wanted},
	); !errors.Is(err, errForeignFlow) {
		t.Fatalf("expected conflict with a foreign rule, got %v", err)
	}
}

func TestRulesMatchExperimenterInstruction(t *testing.T) {
	installed := []byte{0xff, 0xff, 0, 8, 0, 0, 0x23, 0x20}

	tests := []struct {
		name          string
		desired       []byte
		same          bool
		foreign       bool
		priorityDelta uint16
		wantError     error
	}{
		{name: "existing instruction", desired: installed, same: true},
		{
			name:    "different experimenter",
			desired: []byte{0xff, 0xff, 0, 8, 0, 0, 0x23, 0x21},
			same:    false,
		},
		{
			name:      "conflicting foreign rule",
			desired:   installed,
			foreign:   true,
			wantError: errForeignFlow,
		},
		{name: "unrelated foreign rule", desired: installed, foreign: true, priorityDelta: 1},
	}
	for _, tt := range tests {
		t.Run(
			tt.name,
			func(t *testing.T) {
				ctx := t.Context()
				reader, peer := net.Pipe()
				defer reader.Close()
				defer peer.Close()
				rule := openflow15.NewFlowMod()
				rule.Cookie = mwanFlowCookie
				rule.AddInstruction(wireInstruction{Buffer: util.NewBuffer(tt.desired)})
				result := make(chan error, 1)
				go func() {
					h, _, err := readOpenFlow(ctx, peer)
					if err != nil {
						result <- err

						return
					}

					desc := openflow15.NewFlowDesc()
					desc.TableId, desc.Priority, desc.Cookie = rule.TableId, rule.Priority, rule.Cookie
					desc.Priority += tt.priorityDelta
					if tt.foreign {
						desc.Cookie = 42
					}

					desc.AddInstruction(wireInstruction{Buffer: util.NewBuffer(installed)})
					reply := new(openflow15.MultipartReply)
					reply.Header = openflow15.NewOfp15Header()
					reply.Header.Type = openflow15.Type_MultiPartReply
					reply.Xid = h.Xid
					reply.Type = openflow15.MultipartType_FlowDesc
					reply.Body = []util.Message{desc}
					result <- sendOpenFlow(ctx, peer, reply)
				}()
				current, err := readManagedFlows(ctx, reader)
				if err != nil {
					t.Fatal(err)
				}

				same, err := rulesMatch(current, []*openflow15.FlowMod{rule})
				if !errors.Is(err, tt.wantError) {
					t.Fatalf("rulesMatch error = %v, want %v", err, tt.wantError)
				}

				if err := <-result; err != nil {
					t.Fatal(err)
				}

				if same != tt.same {
					t.Fatalf("rulesMatch returned %t, want %t", same, tt.same)
				}
			},
		)
	}
}
