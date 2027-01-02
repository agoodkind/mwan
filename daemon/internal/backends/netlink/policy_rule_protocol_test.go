package netlink

// Policy rule protocol unit tests verify FRA_PROTOCOL encoding, decoding, and
// matching without requiring Linux netlink privileges.
//
// Example:
//
//	A netlink RTM_DELRULE message carrying FRA_PROTOCOL=150 decodes to
//	RuleEvent.Protocol == OwnedRuleProtocol.

import (
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"syscall"
	"testing"

	"goodkind.io/mwan/core/netstate"

	"golang.org/x/sys/unix"
)

func TestRulesMatchRejectsForeignProtocol(t *testing.T) {
	owned := CurrentRule{
		Priority: 200,
		Mark:     0x1,
		IifName:  "lan0",
		TableID:  100,
		Protocol: netstate.OwnedRuleProtocol,
	}
	foreign := owned
	foreign.Protocol = unix.RTPROT_BOOT

	want := netstate.DesiredRule{
		Family:   "inet6",
		Priority: 200,
		Mark:     0x1,
		IifName:  "lan0",
		TableID:  100,
	}

	if !rulesMatch(owned, want) {
		t.Fatalf("rulesMatch(%+v, %+v) = false, want true", owned, want)
	}

	if rulesMatch(foreign, want) {
		t.Fatalf("rulesMatch(%+v, %+v) = true, want false for foreign protocol", foreign, want)
	}
}

func TestBuildNetlinkRuleDefaultsAndPreservesProtocol(t *testing.T) {
	defaulted, err := buildNetlinkRule(
		"inet6",
		netstate.DesiredRule{Priority: 200, TableID: 100},
	)
	if err != nil {
		t.Fatalf("buildNetlinkRule defaulted: %v", err)
	}

	if defaulted.Protocol != netstate.OwnedRuleProtocol {
		t.Fatalf("defaulted protocol = %d, want %d", defaulted.Protocol, netstate.OwnedRuleProtocol)
	}

	explicit, err := buildNetlinkRule(
		"inet6",
		netstate.DesiredRule{Priority: 200, TableID: 100, Protocol: unix.RTPROT_STATIC},
	)
	if err != nil {
		t.Fatalf("buildNetlinkRule explicit: %v", err)
	}

	if explicit.Protocol != unix.RTPROT_STATIC {
		t.Fatalf("explicit protocol = %d, want %d", explicit.Protocol, unix.RTPROT_STATIC)
	}

	roundTripped := ruleToCurrent(*explicit)
	if roundTripped.Protocol != unix.RTPROT_STATIC {
		t.Fatalf("ruleToCurrent protocol = %d, want %d", roundTripped.Protocol, unix.RTPROT_STATIC)
	}
}

func TestUnmarshalRuleDeletionDecodesProtocol(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	msg := buildTestDelRuleMessage(unix.AF_INET6, 100, 200, []byte{netstate.OwnedRuleProtocol})
	event, err := UnmarshalRuleDeletion(log, msg)
	if err != nil {
		t.Fatalf("UnmarshalRuleDeletion: %v", err)
	}

	if event.Protocol != netstate.OwnedRuleProtocol {
		t.Fatalf("event.Protocol = %d, want %d", event.Protocol, netstate.OwnedRuleProtocol)
	}

	if event.Priority != 200 || event.TableID != 100 {
		t.Fatalf("event = %+v, want priority=200 table=100", event)
	}

	badMsg := buildTestDelRuleMessage(
		unix.AF_INET6,
		100,
		200,
		[]byte{netstate.OwnedRuleProtocol, 0},
	)
	if _, err := UnmarshalRuleDeletion(log, badMsg); !errors.Is(err, errInvalidProtocolLength) {
		t.Fatalf("invalid protocol length err = %v, want %v", err, errInvalidProtocolLength)
	}
}

func buildTestDelRuleMessage(
	family byte,
	tableID uint32,
	priority uint32,
	protocolBytes []byte,
) syscall.NetlinkMessage {
	data := make([]byte, unix.SizeofRtMsg)
	data[0] = family

	appendAttr := func(attrType uint16, payload []byte) {
		attrLen := syscall.SizeofRtAttr + len(payload)
		aligned := (attrLen + 3) &^ 3
		buf := make([]byte, aligned)
		binary.NativeEndian.PutUint16(buf[0:2], uint16(attrLen))
		binary.NativeEndian.PutUint16(buf[2:4], attrType)
		copy(buf[4:], payload)
		data = append(data, buf...)
	}

	var u32 [4]byte
	binary.NativeEndian.PutUint32(u32[:], priority)
	appendAttr(unix.FRA_PRIORITY, u32[:])
	binary.NativeEndian.PutUint32(u32[:], tableID)
	appendAttr(unix.FRA_TABLE, u32[:])
	appendAttr(unix.FRA_PROTOCOL, protocolBytes)

	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: unix.RTM_DELRULE},
		Data:   data,
	}
}
