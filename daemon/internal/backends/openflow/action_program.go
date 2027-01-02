package openflow

// Before the translation compiler puts bucket actions in a helper flow, it
// checks whether a resubmit depends on the original table. It checks the
// bucket's own actions and recursively checks any groups the bucket uses.

import (
	"encoding/binary"
	"fmt"
	"log/slog"

	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"

	"goodkind.io/mwan/core/ovs"
)

type bucketProgram = ovs.BucketProgram

func programNeedsCaller(
	program bucketProgram,
	groups map[uint32][]bucketProgram,
	seen map[uint32]bool,
) bool {
	if program.CurrentTable {
		return true
	}

	if !program.HasGroup || seen[program.Group] {
		return false
	}

	seen[program.Group] = true
	for _, child := range groups[program.Group] {
		if programNeedsCaller(child, groups, seen) {
			return true
		}
	}

	return false
}

func actionBytes[T interface{ MarshalBinary() ([]byte, error) }](items []T) ([]byte, error) {
	var wire []byte

	for _, item := range items {
		data, err := item.MarshalBinary()
		if err != nil {
			slog.Error("OpenFlow action encoding failed", "err", err)

			return nil, fmt.Errorf("encode OpenFlow actions: %w", err)
		}

		wire = append(wire, data...)
	}

	return wire, nil
}

func applyWire(actions []byte) (*wireInstruction, error) {
	data := make([]byte, instructionSize, len(actions)+instructionSize)
	binary.BigEndian.PutUint16(data, openflow15.InstrType_APPLY_ACTIONS)
	data = append(data, actions...)
	length := len(data)
	if length > maxFlowSize {
		return nil, errFlowSize
	}

	binary.BigEndian.PutUint16(data[2:], uint16(length))

	return &wireInstruction{util.NewBuffer(data)}, nil
}
