package openflow

// OpenFlow readback inspects buckets in groups outside mwan's namespace when
// prefix translation needs to allocate helper tables. A resubmit to table 42,
// for example, marks that table as reserved for existing traffic.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/ovs"
)

var errReferencedGroup = errors.New("cannot delete an OpenFlow group referenced by a retained flow")

func checkGroupDeletionReferences(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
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

	if err := checkRetainedGroupReferences(ctx, parser, flows, removed, ruleNames); err != nil {
		return err
	}

	for _, group := range removed {
		if err := checkForeignGroupReferences(ctx, conn, group); err != nil {
			return err
		}
	}

	return nil
}

func checkRetainedGroupReferences(
	ctx context.Context,
	parser ovs.FlowParser,
	flows []*openflow15.FlowMod,
	removed []uint32,
	ruleNames map[uint64]string,
) error {
	for _, flow := range flows {
		wire, err := actionBytes(flow.Instructions)
		if err != nil {
			return err
		}

		group, err := parser.FindGroupReference(wire, removed)
		if err != nil {
			return fmt.Errorf("find group reference: %w", err)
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

func checkForeignGroupReferences(ctx context.Context, conn net.Conn, group uint32) error {
	// OVS matches the group actions that make a flow subject to group deletion.
	filter := openflow15.NewFlowStatsRequest()
	filter.TableId = openflow15.OFPTT_ALL
	filter.OutGroup = group

	return readDescriptions(
		ctx,
		conn,
		openflow15.MultipartType_FlowDesc,
		filter,
		flowDescriptionLength,
		func(record []byte) error {
			cookie := binary.BigEndian.Uint64(record[flowDescriptionCookie:])
			if cookie&mwanFlowMask == mwanFlowCookie {
				return nil
			}

			err := fmt.Errorf(
				"%w: group %d, foreign flow in table %d with priority %d and cookie %#x",
				errReferencedGroup,
				group&maxGroupID,
				record[flowDescriptionTable],
				binary.BigEndian.Uint16(record[flowDescriptionPriority:]),
				cookie,
			)
			slog.ErrorContext(ctx, "OpenFlow group still in use", "err", err)

			return err
		},
	)
}

func inspectGroupTables(
	parser ovs.FlowParser,
	record []byte,
	installed *installedEntries,
	groupID uint32,
) error {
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

		program, err := parser.InspectActions(
			data[bucketHeaderLength:actionsEnd],
			true,
			&installed.references,
		)
		if err != nil {
			slog.Error("Inspecting bucket actions failed", "group", groupID, "err", err)

			return fmt.Errorf("inspect bucket actions: %w", err)
		}

		installed.dependencies[groupID] = append(installed.dependencies[groupID], program)
		data = data[size:]
	}

	return nil
}
