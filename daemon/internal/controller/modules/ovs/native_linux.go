//go:build linux && cgo

package ovs

// On Linux, OpenFlow compilation and inspection use cgo to call libopenvswitch.
// The wrapper copies parser and action inspection results into Go memory
// before freeing the C buffers.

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
)

func validateFlowWire(data []byte) error {
	message := C.mwan_validate_flow(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
	)
	if message != nil {
		err := fmt.Errorf("%w: %s", errExpression, C.GoString(message))
		slog.Error("OVS rejected the match and actions", "err", err)

		return err
	}

	return nil
}

func marshalText(
	kind expressionType,
	expression string,
	numbers map[string]uint32,
) ([]byte, error) {
	if strings.IndexByte(expression, 0) >= 0 {
		return nil, errTextNUL
	}
	ports := C.mwan_ports_new()
	defer C.mwan_ports_free(ports)
	for name, number := range numbers {
		if strings.IndexByte(name, 0) >= 0 {
			return nil, errTextNUL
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
				errUnknownFlowPort,
			)

			return nil, fmt.Errorf("%w: %s (%d)", errUnknownFlowPort, name, number)
		}
	}
	text := C.CString(expression)
	defer C.mwan_string_free(text)
	wire := C.mwan_parse(ports, C.int(kind), text, groupNamespace, maxGroupID)
	if wire.error != nil {
		defer C.mwan_string_free(wire.error)

		return nil, fmt.Errorf("%w: %s", errExpression, C.GoString(wire.error))
	}
	defer C.mwan_string_free(wire.data)
	if wire.size > maxFlowSize {
		return nil, errFlowSize
	}

	return slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(wire.data)), int(wire.size))), nil
}

func findGroupReference(data []byte, groups []uint32) (uint32, error) {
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
		err := fmt.Errorf("%w: %s", errExpression, C.GoString(message))
		slog.Error("OpenFlow instruction decoding failed", "err", err)

		return 0, err
	}

	return uint32(match), nil
}

func inspectActions(data []byte, bucket bool, tables *[256]byte) (bucketProgram, error) {
	if len(data) == 0 {
		var empty bucketProgram

		return empty, nil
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

		detail := fmt.Errorf("%w: %s", errExpression, C.GoString(wire.error))
		slog.Error("OpenFlow action decoding failed", "err", detail)

		return bucketProgram{}, detail
	}
	defer C.mwan_string_free(wire.data)

	return bucketProgram{
		actions: slices.Clone(
			unsafe.Slice((*byte)(unsafe.Pointer(wire.data)), int(wire.size)),
		),
		currentTable: wire.current_table != 0,
		hasGroup:     wire.has_group != 0,
		group:        uint32(wire.target_group),
	}, nil
}

func marshalCTFlush(zone uint16, addr netip.Addr, matchReplyDst bool) ([]byte, error) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		err := fmt.Errorf("%w: invalid CT flush address", errCTFlushFailed)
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

		err := fmt.Errorf("%w: %s", errCTFlushFailed, C.GoString(wire.error))
		slog.Error("OVS CT flush encoding failed", "zone", zone, "addr", addr, "err", err)

		return nil, err
	}

	defer C.mwan_string_free(wire.data)

	return slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(wire.data)), int(wire.size))), nil
}

func extractCTNAT(data []byte, bucket bool) ([]ctNATBinding, error) {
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

		detail := fmt.Errorf("%w: %s", errExpression, C.GoString(list.error))
		slog.Error("OpenFlow CT NAT extraction failed", "err", detail)

		return nil, detail
	}

	if list.entries == nil || list.count == 0 {
		return nil, nil
	}

	defer C.mwan_ct_nat_free(list.entries)

	rawEntries := unsafe.Slice(list.entries, int(list.count))
	bindings := make([]ctNATBinding, 0, len(rawEntries))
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

		bindings = append(
			bindings,
			normalizeCTNATBinding(ctNATBinding{
				zone:    uint16(raw.zone),
				isSNAT:  raw.is_snat != 0,
				addrMin: addrMin,
				addrMax: addrMax,
			}),
		)
	}

	return bindings, nil
}

type deleteLearnedTarget struct {
	tableID uint8
	cookie  uint64
}

func extractDeleteLearned(data []byte) ([]deleteLearnedTarget, error) {
	if len(data) == 0 {
		return nil, nil
	}

	list := C.mwan_extract_delete_learned(
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(data))),
		C.size_t(len(data)),
	)
	if list.error != nil {
		defer C.mwan_string_free(list.error)

		detail := fmt.Errorf("%w: %s", errExpression, C.GoString(list.error))
		slog.Error("OpenFlow delete_learned extraction failed", "err", detail)

		return nil, detail
	}

	if list.entries == nil || list.count == 0 {
		return nil, nil
	}

	defer C.mwan_learn_free(list.entries)

	rawEntries := unsafe.Slice(list.entries, int(list.count))
	targets := make([]deleteLearnedTarget, 0, len(rawEntries))
	for _, raw := range rawEntries {
		targets = append(
			targets,
			deleteLearnedTarget{
				tableID: uint8(raw.table_id),
				cookie:  uint64(raw.cookie),
			},
		)
	}

	return targets, nil
}
