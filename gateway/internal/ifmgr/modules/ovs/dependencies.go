package ovs

// OpenFlow readback inspects buckets in groups outside mwan's namespace when
// prefix translation needs to allocate helper tables. A resubmit to table 42,
// for example, marks that table as reserved for existing traffic.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"

	"antrea.io/libOpenflow/openflow15"
)

var errReferencedGroup = errors.New("cannot delete an OpenFlow group referenced by a retained flow")

func checkRetainedGroupReferences(
	ctx context.Context,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	ruleNames map[uint64]string,
) error {
	var removed []uint32

	for _, group := range groups {
		if group.Command == openflow15.OFPGC_DELETE {
			removed = append(removed, group.GroupId)
		}
	}

	if len(removed) == 0 {
		return nil
	}

	for _, flow := range flows {
		wire, err := actionBytes(flow.Instructions)
		if err != nil {
			return err
		}

		group, err := findGroupReference(wire, removed)
		if err != nil {
			return err
		}

		if group != 0 {
			id := group & maxGroupID
			label := flowLabel(flow, ruleNames)
			err := fmt.Errorf("%w: group %d, %s", errReferencedGroup, id, label)
			slog.ErrorContext(ctx, "OpenFlow group still in use", "err", err)

			return err
		}
	}

	return nil
}

func inspectGroupTables(record []byte, installed *installedEntries, groupID uint32) error {
	if len(record) < groupDescriptionLength {
		return errFlowDescription
	}

	end := groupDescriptionLength + int(binary.BigEndian.Uint16(record[8:]))
	if end > len(record) {
		return errFlowDescription
	}

	for data := record[groupDescriptionLength:end]; len(data) > 0; {
		if len(data) < bucketHeaderLength {
			return errFlowDescription
		}

		size := int(binary.BigEndian.Uint16(data))
		actionsEnd := bucketHeaderLength + int(binary.BigEndian.Uint16(data[2:]))
		if size < actionsEnd || size > len(data) {
			return errFlowDescription
		}

		program, err := inspectActions(
			data[bucketHeaderLength:actionsEnd],
			true,
			&installed.references,
		)
		if err != nil {
			return err
		}

		installed.dependencies[groupID] = append(installed.dependencies[groupID], program)
		data = data[size:]
	}

	return nil
}
