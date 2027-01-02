package systemd

import (
	"context"
	"fmt"
	"log/slog"
	"sort"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"
	"github.com/godbus/dbus/v5"
)

const (
	systemdService  = "org.freedesktop.systemd1"
	systemdManager  = systemdService + ".Manager"
	systemdObject   = "/org/freedesktop/systemd1"
	failedUnitState = "failed"
)

// SdNotify sends a readiness, reloading, or stopping notification through the
// systemd notify socket.
//
// The daemon calls SdNotify during startup, reload, and shutdown so systemd
// tracks service readiness and transition state over NOTIFY_SOCKET.
//
// Example:
//
//	Sending "READY=1" returns true when NOTIFY_SOCKET accepts the message
//	and false with a nil error when no socket is configured.
func SdNotify(unsetEnvironment bool, state string) (bool, error) {
	sent, err := systemddaemon.SdNotify(unsetEnvironment, state)
	if err != nil {
		slog.Warn("systemd sd_notify failed", "state", state, "err", err)

		return sent, fmt.Errorf("sd_notify %q: %w", state, err)
	}

	return sent, nil
}

// UnitStatusReader queries failed systemd units over the system D-Bus.
type UnitStatusReader struct{}

// NewUnitStatusReader returns a UnitStatusReader backed by the system D-Bus.
//
// The daemon runtime passes NewUnitStatusReader into core/api health checks
// so GetHealth reports failed systemd units.
//
// Example:
//
//	Calling FailedUnits returns a sorted slice such as ["mwan.service"]
//	when systemd reports failed units.
func NewUnitStatusReader() UnitStatusReader {
	return UnitStatusReader{}
}

type dbusUnitStatus struct {
	Name        string
	Description string
	LoadState   string
	ActiveState string
	SubState    string
	Following   string
	Path        dbus.ObjectPath
	JobID       uint32
	JobType     string
	JobPath     dbus.ObjectPath
}

// FailedUnits lists active failed systemd unit names sorted alphabetically.
//
// Health checks call FailedUnits over the system D-Bus to surface failed
// services in GetHealth responses.
//
// Example:
//
//	When no units are failed, FailedUnits returns an empty slice and nil.
func (UnitStatusReader) FailedUnits(ctx context.Context) ([]string, error) {
	connection, err := dbus.SystemBusPrivate()
	if err != nil {
		return nil, failure("connect system bus for unit status", err)
	}

	defer func() { _ = connection.Close() }()

	if err := connection.Auth(nil); err != nil {
		return nil, failure("authenticate system bus for unit status", err)
	}

	if err := connection.Hello(); err != nil {
		return nil, failure("register system bus for unit status", err)
	}

	var units []dbusUnitStatus
	if err := connection.Object(systemdService, dbus.ObjectPath(systemdObject)).
		CallWithContext(
			ctx,
			systemdManager+".ListUnitsByPatterns",
			0,
			[]string{failedUnitState},
			[]string{},
		).Store(
		&units,
	); err != nil {
		return nil, failure("list failed systemd units", err)
	}

	names := make([]string, 0, len(units))
	for _, unit := range units {
		names = append(names, unit.Name)
	}

	sort.Strings(names)

	return names, nil
}
