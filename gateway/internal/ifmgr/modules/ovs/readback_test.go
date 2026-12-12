package ovs

// An in-memory OpenFlow peer returns installed rules with an extension instruction.
// Reconciliation compares the instruction bytes for a rule mwan owns. A foreign
// rule conflicts only when it uses the same switch match, table, and priority.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"

	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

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
	if err := installed.readTranslationFlows(ctx, conn, rules); err != nil {
		t.Fatal(err)
	}

	if installed.references[6] == 0 || len(installed.flows) != 2 {
		t.Fatalf(
			"expected to reserve the learned table without retaining its matches: %+v",
			installed,
		)
	}

	wanted := openflow15.NewFlowMod()
	wanted.TableId, wanted.Priority, wanted.Cookie = 0, 0, mwanFlowCookie|1
	if same, err := rulesMatch(
		installed.flows,
		[]*openflow15.FlowMod{wanted},
	); err != nil ||
		!same {
		t.Fatalf("unchanged managed rule: match=%t, error=%v", same, err)
	}

	wanted.TableId, wanted.Priority = 1, 50
	if _, err := rulesMatch(
		installed.flows,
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
