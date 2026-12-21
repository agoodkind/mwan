package networkd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	systemddbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
)

const networkdUnit = "systemd-networkd.service"

const activeStateActive = "active"

// ReloadIfRunning requests a systemd-networkd reload when the service is
// active so updated .network and .netdev files take effect without a restart.
//
// Early-boot link setup and runtime reload invoke ReloadIfRunning after
// WriteDir reports changed units. It returns nil when the system bus socket
// is absent or systemd-networkd is inactive because networkd reads the unit
// files when it starts. Calling org.freedesktop.network1.Manager.Reload
// directly avoids a systemd job deadlock with Before ordering.
//
// Example:
//
//	After mwan-daemon updates 20-enatt0.network while systemd-networkd is
//	active, ReloadIfRunning calls Manager.Reload on D-Bus.
func ReloadIfRunning(ctx context.Context) error {
	conn, err := systemddbus.NewSystemConnectionContext(ctx)
	if errors.Is(err, os.ErrNotExist) {
		slog.InfoContext(
			ctx,
			"networkd: system bus socket is absent, so networkd is not running and reads the unit files when it starts",
			"err",
			err,
		)

		return nil
	}

	if err != nil {
		slog.ErrorContext(ctx, "networkd: connecting to systemd failed", "err", err)

		return fmt.Errorf("connect to systemd: %w", err)
	}

	defer conn.Close()

	statuses, err := conn.ListUnitsByNamesContext(ctx, []string{networkdUnit})
	if err != nil {
		slog.ErrorContext(
			ctx,
			"networkd: reading the unit state failed",
			"unit",
			networkdUnit,
			"err",
			err,
		)

		return fmt.Errorf("read %s state: %w", networkdUnit, err)
	}

	running := false

	for _, status := range statuses {
		if status.Name == networkdUnit && status.ActiveState == activeStateActive {
			running = true
		}
	}

	if !running {
		slog.InfoContext(
			ctx,
			"networkd: not running, so it reads the unit files when it starts",
			"unit",
			networkdUnit,
		)

		return nil
	}

	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		slog.ErrorContext(ctx, "networkd: connecting to the network manager failed", "err", err)

		return fmt.Errorf("connect to network manager: %w", err)
	}
	defer bus.Close()
	manager := bus.Object("org.freedesktop.network1", "/org/freedesktop/network1")
	if err := manager.CallWithContext(
		ctx,
		"org.freedesktop.network1.Manager.Reload",
		0,
	).Err; err != nil {
		slog.ErrorContext(ctx, "networkd: reload request failed", "unit", networkdUnit, "err", err)

		return fmt.Errorf("reload %s: %w", networkdUnit, err)
	}

	slog.InfoContext(ctx, "networkd: reloaded", "unit", networkdUnit)

	return nil
}
