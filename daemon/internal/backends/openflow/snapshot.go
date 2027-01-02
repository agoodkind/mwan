package openflow

// NPTv6 must avoid tables that other controllers occupy or reference. OVS
// reads counters for every FLOW_DESC result, including learned entries. The
// initial FLOW_MONITOR reply supplies matches and instructions without those
// counters. A verified occupancy snapshot lets the daemon read only managed
// flows between changes to foreign table references.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
)

var errTableChange = errors.New("foreign table reservations changed during OpenFlow readback")

const (
	flowUpdateLength   = 24
	flowUpdateEvent    = 2
	flowUpdateTable    = 4
	flowUpdateReason   = 5
	flowUpdatePriority = 10
	flowUpdateCookie   = 16

	flowRemovedIdleTimeout = 0
	flowRemovedHardTimeout = 1
	flowRemovedEviction    = 5
)

// A new reservation or a broken event sequence during the managed read
// requires one full snapshot. Repeated learns in the same table are safe.
func (installed *installedEntries) readWatchedFlows(
	ctx context.Context,
	conn net.Conn,
) (occupancy, error) {
	before, err := installed.watch.checkpoint(ctx)
	if err != nil || !before.verified {
		return before, err
	}

	flows, err := readManagedFlows(ctx, conn)
	if err != nil {
		return before, err
	}

	after, err := installed.watch.checkpoint(ctx)
	if err != nil || after != before {
		return after, err
	}

	for table, used := range after.tables {
		installed.references[table] |= used
	}

	installed.managedOnly = true
	installed.flows = flows

	return after, nil
}

func (installed *installedEntries) readTranslationFlows(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	rules []ovsconfig.Flow,
) error {
	var baseline occupancy
	if installed.watch != nil {
		current, err := installed.readWatchedFlows(ctx, conn)
		if err != nil || installed.managedOnly {
			return err
		}

		baseline = current
	}

	var occupied, references [256]byte
	err := installed.readInitialFlows(ctx, parser, conn, rules, &occupied, &references)
	if err != nil {
		return err
	}

	for table, used := range references {
		installed.references[table] |= used
	}

	if installed.watch != nil {
		latest, err := installed.watch.checkpoint(ctx)
		if err != nil {
			return err
		}

		if latest != baseline {
			return errTableChange
		}

		for table, used := range latest.tables {
			installed.references[table] |= used
		}

		if references == [256]byte{} {
			installed.watch.seed(baseline.generation, occupied)
		}
	}

	return nil
}

func (installed *installedEntries) readInitialFlows(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	rules []ovsconfig.Flow,
	occupied *[256]byte,
	references *[256]byte,
) error {
	// OVS requires at least one change flag, even for an initial snapshot.
	request := openflow15.NewFlowMonitorRequest(1)
	request.OutPort = openflow15.P_ANY
	request.OutGroup = openflow15.OFPG_ANY
	request.TableId = openflow15.OFPTT_ALL
	request.Flags = openflow15.FMF_INITIAL | openflow15.FMF_INSTRUCTIONS | openflow15.FMF_MODIFY

	type selector struct {
		table    uint8
		priority uint16
	}

	configured := make(map[selector]bool, len(rules))
	for _, rule := range rules {
		configured[selector{rule.Table, rule.Priority}] = true
	}

	installed.flows = make(map[flowIdentity]flowContents)
	var previous []byte

	return readDescriptions(
		ctx,
		conn,
		openflow15.MultipartType_FlowMonitor,
		request,
		flowUpdateLength,
		func(record []byte) error {
			if binary.BigEndian.Uint16(record[flowUpdateEvent:]) != openflow15.FME_INITIAL {
				return errFlowDescription
			}

			table := record[flowUpdateTable]
			priority := binary.BigEndian.Uint16(record[flowUpdatePriority:])
			cookie := binary.BigEndian.Uint64(record[flowUpdateCookie:])
			match, instructions, err := splitFlowFields(record[flowUpdateLength:])
			if err != nil {
				return err
			}

			// Only a matching table and priority can conflict with a configured
			// rule. Learned flows often share one action across many matches.
			if cookie&mwanFlowMask != mwanFlowCookie {
				installed.references[table] = 1
				occupied[table] = 1
				if !bytes.Equal(instructions, previous) {
					_, err = parser.InspectActions(instructions, false, references)
					if err != nil {
						slog.ErrorContext(
							ctx,
							"Inspecting snapshot flow actions failed",
							"err",
							err,
						)

						return fmt.Errorf("inspect snapshot actions: %w", err)
					}

					previous = append(previous[:0], instructions...)
				}

				if !configured[selector{table, priority}] {
					return nil
				}
			}

			key, err := decodedFlowKey(table, priority, cookie, match, instructions)
			if err != nil {
				return err
			}

			installed.flows[key.identity] = key.contents

			return nil
		},
	)
}
