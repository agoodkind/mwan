package openflow

// OpenFlow 1.5 meters rate-limit packets diverted to Linux packet traps.
// Because Open vSwitch does not stage OFPT_METER_MOD inside OpenFlow bundles,
// meters are added or modified before the flow bundle commits, and stale
// trap-managed meters are deleted after the bundle removes references to them.
//
// Example:
//
//	Trap wan-48 (MeterID 1000, rate 1000 pps) installs OFPMC_ADD before the
//	bundle stages flow actions referencing meter:1000.

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

const (
	meterAllID            = 0xffffffff
	meterDescHeaderLength = 8
	meterBandHeaderLength = 12
)

type installedMeter struct {
	flags uint16
	rate  uint32
}

func readManagedMeters(
	ctx context.Context,
	conn net.Conn,
) (map[uint32]installedMeter, error) {
	current := make(map[uint32]installedMeter)
	filter := openflow15.NewMeterMultipartRequest(meterAllID)
	err := readDescriptions(
		ctx,
		conn,
		openflow15.MultipartType_MeterDesc,
		filter,
		meterDescHeaderLength,
		func(record []byte) error {
			if len(record) < meterDescHeaderLength {
				return errFlowDescription
			}

			flags := binary.BigEndian.Uint16(record[2:4])
			meterID := binary.BigEndian.Uint32(record[4:8])
			if !packettrap.IsManagedMeterID(meterID) {
				return nil
			}

			var rate uint32
			if len(record) >= meterDescHeaderLength+meterBandHeaderLength {
				rate = binary.BigEndian.Uint32(
					record[meterDescHeaderLength+4 : meterDescHeaderLength+8],
				)
			}

			current[meterID] = installedMeter{
				flags: flags,
				rate:  rate,
			}

			return nil
		},
	)

	return current, err
}

func reconcileTrapMeters(
	ctx context.Context,
	conn net.Conn,
	traps []packettrap.Trap,
) ([]uint32, error) {
	current, err := readManagedMeters(ctx, conn)
	if err != nil {
		return nil, err
	}

	remaining := maps.Clone(current)
	sent := false

	for _, trap := range traps {
		existing, found := remaining[trap.MeterID]
		delete(remaining, trap.MeterID)

		desiredFlags := uint16(openflow15.MF_PKTPS | openflow15.MF_STATS)
		if found && existing.flags == desiredFlags && existing.rate == trap.RateLimitPPS {
			continue
		}

		cmd := uint16(openflow15.MC_ADD)
		if found {
			cmd = openflow15.MC_MODIFY
		}

		mod, err := packettrap.MeterMod(trap, cmd)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"Packet trap meter encoding failed",
				"meter",
				trap.MeterID,
				"err",
				err,
			)

			return nil, fmt.Errorf("build packet trap meter %d: %w", trap.MeterID, err)
		}

		if err := sendOpenFlow(ctx, conn, mod); err != nil {
			return nil, err
		}

		sent = true
	}

	if sent {
		if err := exchangeMeterBarrier(ctx, conn); err != nil {
			return nil, err
		}
	}

	return slices.Sorted(maps.Keys(remaining)), nil
}

func deleteStaleTrapMeters(
	ctx context.Context,
	conn net.Conn,
	staleIDs []uint32,
) error {
	if len(staleIDs) == 0 {
		return nil
	}

	for _, meterID := range staleIDs {
		mod := packettrap.MeterDeleteMod(meterID)
		if err := sendOpenFlow(ctx, conn, mod); err != nil {
			return err
		}
	}

	return exchangeMeterBarrier(ctx, conn)
}

func exchangeMeterBarrier(ctx context.Context, conn net.Conn) error {
	barrier := openflow15.NewBarrierRequest()
	if err := sendOpenFlow(ctx, conn, barrier); err != nil {
		return err
	}

	var rejected []error
	_, err := receiveOpenFlow(
		ctx,
		conn,
		openflow15.Type_BarrierReply,
		barrier.Xid,
		func(rejection *openFlowRejectionError) bool {
			if rejection.xid == barrier.Xid {
				return false
			}

			rejected = append(rejected, rejection)

			return true
		},
	)
	if err != nil {
		return err
	}

	if len(rejected) > 0 {
		failure := fmt.Errorf("install OpenFlow packet trap meters: %w", rejected[0])
		slog.ErrorContext(ctx, "OpenFlow packet trap meter installation failed", "err", failure)

		return failure
	}

	return nil
}
