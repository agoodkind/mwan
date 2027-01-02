//go:build linux && cgo

// Package libovs implements core/ovs.FlowParser using libopenvswitch via cgo.
package libovs

/*
#cgo CFLAGS: -I/opt/parser/include -I/opt/parser/include/include -I/opt/parser/include/lib
#cgo LDFLAGS: -L/opt/parser/lib -lopenvswitch -latomic -lm
#include <stdlib.h>
#include "text.h"
*/
import "C"

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"unsafe"

	"goodkind.io/mwan/core/ovs"
)

var _ ovs.FlowParser = Parser{}

// Parser invokes libopenvswitch to encode, validate, and inspect OpenFlow wire
// expressions.
type Parser struct{}

// New constructs a libopenvswitch FlowParser adapter.
//
// What it does:
//  1. Returns a Parser backed by cgo libopenvswitch
//     bindings.
//
// Example:
//
//	startup wiring -> Parser{}
func New() Parser {
	return Parser{}
}

// ValidateFlowWire checks that encoded match and action bytes satisfy
// libopenvswitch prerequisites.
//
// What it does:
//  1. Sends raw flow bytes to libopenvswitch through cgo
//     and reports any prerequisite error.
//
// Example:
//
//	valid match and actions -> nil error
func (Parser) ValidateFlowWire(data []byte) error {
	message := C.mwan_validate_flow(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
	)
	if message != nil {
		err := fmt.Errorf("%w: %s", ovs.ErrExpression, C.GoString(message))
		slog.Error("OVS rejected the match and actions", "err", err)

		return err
	}

	return nil
}

// MarshalText parses an OpenFlow expression string using libopenvswitch and
// returns the encoded wire bytes.
//
// What it does:
//  1. Substitutes port numbers and invokes libopenvswitch
//     to encode expression as wire bytes.
//
// Example:
//
//	"ip,nw_src=192.0.2.1" -> OXM match bytes
func (Parser) MarshalText(
	kind ovs.ExpressionType,
	expression string,
	numbers map[string]uint32,
) ([]byte, error) {
	if strings.IndexByte(expression, 0) >= 0 {
		return nil, ovs.ErrTextNUL
	}

	ports := C.mwan_ports_new()
	defer C.mwan_ports_free(ports)

	for name, number := range numbers {
		if strings.IndexByte(name, 0) >= 0 {
			return nil, ovs.ErrTextNUL
		}

		port := C.CString(name)
		status := C.mwan_port_add(ports, C.uint32_t(number), port)
		C.mwan_string_free(port)
		if status != 0 {
			slog.Error(
				"OVS port number rejected",
				"port",
				name,
				"number",
				number,
				"err",
				ovs.ErrUnknownFlowPort,
			)

			return nil, fmt.Errorf("%w: %s (%d)", ovs.ErrUnknownFlowPort, name, number)
		}
	}

	text := C.CString(expression)
	defer C.mwan_string_free(text)

	wire := C.mwan_parse(ports, C.int(kind), text, ovs.GroupNamespace, ovs.MaxGroupID)
	if wire.error != nil {
		defer C.mwan_string_free(wire.error)

		return nil, fmt.Errorf("%w: %s", ovs.ErrExpression, C.GoString(wire.error))
	}

	defer C.mwan_string_free(wire.data)
	if wire.size > ovs.MaxFlowSize {
		return nil, ovs.ErrFlowSize
	}

	return slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(wire.data)), int(wire.size))), nil
}

// FindGroupReference decodes OpenFlow instructions and returns the first
// matching group ID referenced from groups.
//
// What it does:
//  1. Passes encoded OpenFlow instructions and candidate
//     group IDs to libopenvswitch through cgo.
//  2. Returns the first referenced group ID, or 0 when
//     the instructions reference none.
//
// Example:
//
//	instructions targeting group 7 with [5, 7] -> 7
func (Parser) FindGroupReference(data []byte, groups []uint32) (uint32, error) {
	if len(data) == 0 || len(groups) == 0 {
		return 0, nil
	}

	var match C.uint32_t

	message := C.mwan_find_group(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
		(*C.uint32_t)(unsafe.Pointer(unsafe.SliceData(groups))),
		C.size_t(len(groups)),
		&match,
	)
	if message != nil {
		err := fmt.Errorf("%w: %s", ovs.ErrExpression, C.GoString(message))
		slog.Error("OpenFlow instruction decoding failed", "err", err)

		return 0, err
	}

	return uint32(match), nil
}

// InspectActions decodes action bytes and extracts group/resubmit metadata.
//
// What it does:
//  1. Passes encoded OpenFlow action bytes to
//     libopenvswitch through cgo.
//  2. Parses the JSON response into an ovs.BucketProgram
//     recording table and group references.
//
// Example:
//
//	action resubmitting to table 10 -> tables[10]=1
func (Parser) InspectActions(
	data []byte,
	bucket bool,
	tables *[256]byte,
) (ovs.BucketProgram, error) {
	if len(data) == 0 {
		return ovs.BucketProgram{
			Actions:      nil,
			CurrentTable: false,
			HasGroup:     false,
			Group:        0,
		}, nil
	}

	var actions C.int
	if bucket {
		actions = 1
	}

	wire := C.mwan_inspect(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
		actions,
		(*C.uint8_t)(unsafe.Pointer(&tables[0])),
	)
	if wire.error != nil {
		defer C.mwan_string_free(wire.error)

		detail := fmt.Errorf("%w: %s", ovs.ErrExpression, C.GoString(wire.error))
		slog.Error("OpenFlow action decoding failed", "err", detail)

		return ovs.BucketProgram{
			Actions:      nil,
			CurrentTable: false,
			HasGroup:     false,
			Group:        0,
		}, detail
	}

	defer C.mwan_string_free(wire.data)

	return ovs.BucketProgram{
		Actions: slices.Clone(
			unsafe.Slice((*byte)(unsafe.Pointer(wire.data)), int(wire.size)),
		),
		CurrentTable: wire.current_table != 0,
		HasGroup:     wire.has_group != 0,
		Group:        uint32(wire.target_group),
	}, nil
}

// MarshalCTFlush encodes an Open vSwitch conntrack flush extension message.
//
// What it does:
//  1. Validates addr and calls libopenvswitch to encode
//     the conntrack flush extension frame.
//
// Example:
//
//	zone 1, 192.0.2.9 -> OpenFlow extension bytes
func (Parser) MarshalCTFlush(zone uint16, addr netip.Addr, matchReplyDst bool) ([]byte, error) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		err := fmt.Errorf("%w: invalid CT flush address", ovs.ErrCTFlushFailed)
		slog.Error("OVS CT flush encoding failed", "zone", zone, "err", err)

		return nil, err
	}

	var (
		isIPv6  C.int
		raw4    [4]byte
		raw16   [16]byte
		addrPtr *C.uint8_t
	)

	if addr.Is6() {
		isIPv6 = 1
		raw16 = addr.As16()
		addrPtr = (*C.uint8_t)(unsafe.Pointer(&raw16[0]))
	} else {
		raw4 = addr.As4()
		addrPtr = (*C.uint8_t)(unsafe.Pointer(&raw4[0]))
	}

	var replyFlag C.int
	if matchReplyDst {
		replyFlag = 1
	}

	wire := C.mwan_encode_ct_flush(C.uint16_t(zone), isIPv6, addrPtr, replyFlag)
	if wire.error != nil {
		defer C.mwan_string_free(wire.error)

		err := fmt.Errorf("%w: %s", ovs.ErrCTFlushFailed, C.GoString(wire.error))
		slog.Error("OVS CT flush encoding failed", "zone", zone, "addr", addr, "err", err)

		return nil, err
	}

	defer C.mwan_string_free(wire.data)

	return slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(wire.data)), int(wire.size))), nil
}

// ExtractCTNAT decodes OpenFlow ct(nat(...)) actions into zone bindings.
//
// What it does:
//  1. Passes encoded flow or bucket action bytes to
//     libopenvswitch through cgo.
//  2. Decodes the returned JSON into []ovs.CTNATBinding.
//
// Example:
//
//	ct(nat(src=192.0.2.9)) -> [{AddrMin: 192.0.2.9}]
func (Parser) ExtractCTNAT(data []byte, bucket bool) ([]ovs.CTNATBinding, error) {
	if len(data) == 0 {
		return nil, nil
	}

	var actions C.int
	if bucket {
		actions = 1
	}

	list := C.mwan_extract_ct_nat(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
		actions,
	)
	if list.error != nil {
		defer C.mwan_string_free(list.error)

		detail := fmt.Errorf("%w: %s", ovs.ErrExpression, C.GoString(list.error))
		slog.Error("OpenFlow CT NAT extraction failed", "err", detail)

		return nil, detail
	}

	if list.entries == nil || list.count == 0 {
		return nil, nil
	}

	defer C.mwan_ct_nat_free(list.entries)

	rawEntries := unsafe.Slice(list.entries, int(list.count))
	bindings := make([]ovs.CTNATBinding, 0, len(rawEntries))

	for _, raw := range rawEntries {
		var addrMin, addrMax netip.Addr
		if raw.is_ipv6 != 0 {
			var minBytes, maxBytes [16]byte
			for i := range minBytes {
				minBytes[i] = byte(raw.addr_min[i])
				maxBytes[i] = byte(raw.addr_max[i])
			}

			addrMin = netip.AddrFrom16(minBytes).Unmap()
			addrMax = netip.AddrFrom16(maxBytes).Unmap()
		} else {
			var minBytes, maxBytes [4]byte
			for i := range minBytes {
				minBytes[i] = byte(raw.addr_min[i])
				maxBytes[i] = byte(raw.addr_max[i])
			}

			addrMin = netip.AddrFrom4(minBytes)
			addrMax = netip.AddrFrom4(maxBytes)
		}

		if !addrMax.IsValid() {
			addrMax = addrMin
		}

		bindings = append(
			bindings,
			ovs.CTNATBinding{
				Zone:    uint16(raw.zone),
				IsSNAT:  raw.is_snat != 0,
				AddrMin: addrMin,
				AddrMax: addrMax,
			},
		)
	}

	return bindings, nil
}

// ExtractDeleteLearned decodes delete_learned actions from OpenFlow bytes.
//
// What it does:
//  1. Passes encoded flow instructions to libopenvswitch
//     through cgo.
//  2. Decodes the returned JSON targets.
//
// Example:
//
//	learn(..., delete_learned) -> []DeleteLearnedTarget
func (Parser) ExtractDeleteLearned(data []byte) ([]ovs.DeleteLearnedTarget, error) {
	if len(data) == 0 {
		return nil, nil
	}

	list := C.mwan_extract_delete_learned(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
	)
	if list.error != nil {
		defer C.mwan_string_free(list.error)

		detail := fmt.Errorf("%w: %s", ovs.ErrExpression, C.GoString(list.error))
		slog.Error("OpenFlow delete_learned extraction failed", "err", detail)

		return nil, detail
	}

	if list.entries == nil || list.count == 0 {
		return nil, nil
	}

	defer C.mwan_learn_free(list.entries)

	rawEntries := unsafe.Slice(list.entries, int(list.count))
	targets := make([]ovs.DeleteLearnedTarget, 0, len(rawEntries))

	for _, raw := range rawEntries {
		targets = append(
			targets,
			ovs.DeleteLearnedTarget{
				TableID: uint8(raw.table_id),
				Cookie:  uint64(raw.cookie),
			},
		)
	}

	return targets, nil
}
