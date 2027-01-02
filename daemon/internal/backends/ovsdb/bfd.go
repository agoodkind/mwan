package ovsdb

// OVSDB BFD session management drives active link
// liveness on configured switch ports. Under NVIDIA
// OVS-DOCA 3.6.0038 with esw_multiport, physical
// port p0 keeps reporting live inside OVS after a
// Linux admin-down command (MWAN-885, MWAN-690).
// Failover therefore uses active ISP health checks
// and BFD sessions rather than OVS port link state
// alone.
//
// Track fixing the NVIDIA multiport port-state
// defect under MWAN-885 and MWAN-887.
//
// Example:
//
//	Configuring WAN port p0 with min-tx 300 ms and
//	mult 3 writes bfd={"enable":"true",
//	"min_tx":"300","min_rx":"300","mult":"3"} and
//	tags external_ids["mwan-bfd"] in OVSDB.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strconv"

	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/core/ovsconfig"
)

const (
	// Port ownership predates BFD. Record the connection separately so removing
	// BFD from WANCONFIG never clears a session that another controller configured.
	bfdOwnerKey  = "mwan-bfd"
	bfdEnableKey = "enable"
	bfdTrueValue = "true"
	bfdMinTxKey  = "min_tx"
	bfdMinRxKey  = "min_rx"
	bfdMultKey   = "mult"
)

// ErrBFDOwner indicates an interface already has external BFD configuration.
var ErrBFDOwner = errors.New(
	"remove the existing external BFD configuration before enabling mwan BFD",
)

func bfdSettings(request *ovsconfig.BFD) map[string]string {
	settings := map[string]string{bfdEnableKey: bfdTrueValue}
	if request.MinTxMillis != 0 {
		settings[bfdMinTxKey] = strconv.FormatUint(uint64(request.MinTxMillis), 10)
	}

	if request.MinRxMillis != 0 {
		settings[bfdMinRxKey] = strconv.FormatUint(uint64(request.MinRxMillis), 10)
	}

	if request.Multiplier != 0 {
		settings[bfdMultKey] = strconv.FormatUint(uint64(request.Multiplier), 10)
	}

	return settings
}

// MatchesBFD reports whether device already reflects the desired BFD state.
//
// What it does:
//  1. Checks the mwan BFD owner marker when request is
//     nil.
//  2. Compares the configured BFD parameters against
//     device when request is set.
//
// Example:
//
//	matching intervals and owner key -> true
func (device *InterfaceRow) MatchesBFD(request *ovsconfig.BFD) bool {
	connection, managed := device.ExternalIDs[bfdOwnerKey]
	if request == nil {
		return !managed
	}

	return managed && connection == request.Connection &&
		maps.Equal(device.BFD, bfdSettings(request))
}

func (device *InterfaceRow) setBFD(request *ovsconfig.BFD) {
	if request == nil {
		delete(device.ExternalIDs, bfdOwnerKey)
		device.BFD = nil

		return
	}

	if device.ExternalIDs == nil {
		device.ExternalIDs = make(map[string]string)
	}

	device.ExternalIDs[bfdOwnerKey] = request.Connection
	device.BFD = bfdSettings(request)
}

func updateBFD(
	ctx context.Context,
	database DatabaseClient,
	uuid string,
	request *ovsconfig.BFD,
) ([]ovsdb.Operation, error) {
	var device InterfaceRow
	device.UUID = uuid
	if err := database.Get(ctx, &device); err != nil {
		slog.ErrorContext(ctx, "OVSDB interface lookup failed", "uuid", uuid, "err", err)

		return nil, fmt.Errorf("read BFD on interface %s: %w", uuid, err)
	}

	if device.MatchesBFD(request) {
		return nil, nil
	}

	if _, managed := device.ExternalIDs[bfdOwnerKey]; !managed && len(device.BFD) != 0 {
		return nil, ErrBFDOwner
	}

	now := 0
	query := database.Where(&device)
	guard, err := query.Wait(
		ovsdb.WaitConditionEqual,
		&now,
		&device,
		&device.BFD,
		&device.ExternalIDs,
	)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVSDB BFD ownership check failed",
			"interface",
			device.Name,
			"err",
			err,
		)

		return nil, fmt.Errorf("check BFD ownership on %q: %w", device.Name, err)
	}

	device.ExternalIDs = maps.Clone(device.ExternalIDs)
	device.setBFD(request)
	changes, err := query.Update(&device, &device.BFD, &device.ExternalIDs)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB BFD update failed", "interface", device.Name, "err", err)

		return nil, fmt.Errorf("update BFD on %q: %w", device.Name, err)
	}

	return append(guard, changes...), nil
}
