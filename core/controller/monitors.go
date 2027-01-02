package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

// MonitorConfig selects an interface for MonitorFactory.
type MonitorConfig struct {
	Iface        string
	Connection   *interfaceintent.Connection
	ConnectionID string
}

// MonitorHandle exposes the event channel for one
// monitored network interface.
type MonitorHandle interface {
	Events() <-chan netstate.Event
}

// MonitorFactory creates a live MonitorHandle for cfg.
type MonitorFactory func(
	ctx context.Context,
	log *slog.Logger,
	cfg MonitorConfig,
) MonitorHandle

// MonitorEventHandler handles one kernel event from an interface monitor.
type MonitorEventHandler func(ctx context.Context, log *slog.Logger, ev netstate.Event)

type monitorCallback func(context.Context, *slog.Logger, netstate.Event) error

var errMonitorCallbackPanic = errors.New("monitor callback panicked")

// StartModuleMonitors starts one netif.Monitor goroutine per interface in
// ifaces during a module's Init pass and routes events through Controller.Run.
//
// Each event dispatches on Controller.Run's event loop so address or link
// callbacks execute after any in-flight Controller.Reconfigure apply or
// rollback completes. Goroutines exit when ctx is cancelled or the monitor
// channel closes; panics in handle are recovered and logged under moduleName.
//
// For example, when an IPv6 address is added on enwan0 during a config reload:
//
//   - The monitor goroutine queues the netlink event onto Controller.Run.
//   - The module handler runs after reload finishes applying or rolling back.
func (env *Env) StartModuleMonitors(
	ctx context.Context,
	log *slog.Logger,
	moduleName string,
	ifaces []string,
	connections []interfaceintent.Connection,
	handle MonitorEventHandler,
) {
	if env == nil || env.StartMonitor == nil {
		return
	}

	startIfaceMonitors(
		ctx,
		log,
		env.StartMonitor,
		moduleName,
		ifaces,
		connections,
		func(eventCtx context.Context, eventLog *slog.Logger, event netstate.Event) error {
			return env.dispatchMonitorEvent(eventCtx, eventLog, event, handle)
		},
	)
}

func (env *Env) dispatchMonitorEvent(
	ctx context.Context,
	log *slog.Logger,
	event netstate.Event,
	handle MonitorEventHandler,
) error {
	dispatch := func() {
		if ctx.Err() == nil {
			handle(ctx, log, event)
		}
	}
	if env.monitorDispatch == nil {
		dispatch()

		return nil
	}

	completed := make(chan error, 1)
	run := func() {
		defer func() {
			var failure error
			if recovered := recover(); recovered != nil {
				failure = fmt.Errorf("%w: %v", errMonitorCallbackPanic, recovered)
			}

			completed <- failure
		}()

		dispatch()
	}

	select {
	case <-ctx.Done():
		return nil
	case env.monitorDispatch <- run:
	}

	select {
	case <-ctx.Done():
		return nil
	case failure := <-completed:
		return failure
	}
}

// StartIfaceMonitors starts one netif.Monitor per interface in ifaces.
//
// Each monitor runs in a panic-guarded goroutine that passes events to handle.
// Goroutines exit when ctx is cancelled or the event channel closes.
//
// Example:
//
//	Input:  ifaces enwan0 and enwebpass0 with moduleName "addresses"
//	Output: two monitors running with journal entries tagged addresses
func StartIfaceMonitors(
	ctx context.Context,
	log *slog.Logger,
	factory MonitorFactory,
	moduleName string,
	ifaces []string,
	connections []interfaceintent.Connection,
	handle MonitorEventHandler,
) {
	if factory == nil {
		return
	}

	startIfaceMonitors(
		ctx,
		log,
		factory,
		moduleName,
		ifaces,
		connections,
		func(eventCtx context.Context, eventLog *slog.Logger, event netstate.Event) error {
			handle(eventCtx, eventLog, event)

			return nil
		},
	)
}

func startIfaceMonitors(
	ctx context.Context,
	log *slog.Logger,
	factory MonitorFactory,
	moduleName string,
	ifaces []string,
	connections []interfaceintent.Connection,
	handle monitorCallback,
) {
	for _, iface := range ifaces {
		monitor := factory(
			ctx,
			log,
			MonitorConfig{
				Iface:        iface,
				Connection:   connectionForIface(connections, iface),
				ConnectionID: "",
			},
		)
		if monitor == nil {
			continue
		}

		go func(monitoredIface string, monitored MonitorHandle) {
			var failure error

			defer func() {
				recovered := recover()
				if recovered != nil {
					failure = fmt.Errorf("%w: %v", errMonitorCallbackPanic, recovered)
				}

				if failure == nil {
					return
				}

				log.ErrorContext(
					ctx,
					moduleName+": monitor goroutine panicked",
					"iface",
					monitoredIface,
					"err",
					failure,
				)
			}()

			failure = drainIfaceMonitor(ctx, log, moduleName, monitoredIface, monitored, handle)
		}(
			iface,
			monitor,
		)
	}
}

func connectionForIface(
	connections []interfaceintent.Connection,
	iface string,
) *interfaceintent.Connection {
	for i := range connections {
		if connections[i].Name == iface && connections[i].Link != nil {
			return &connections[i]
		}
	}

	return nil
}

func drainIfaceMonitor(
	ctx context.Context,
	log *slog.Logger,
	moduleName string,
	iface string,
	monitor MonitorHandle,
	handle monitorCallback,
) error {
	log = log.With("monitor_iface", iface)
	events := monitor.Events()

	for {
		select {
		case <-ctx.Done():
			log.DebugContext(ctx, moduleName+": monitor drain exiting")

			return nil
		case event, ok := <-events:
			if !ok {
				log.WarnContext(ctx, moduleName+": monitor event channel closed")

				return nil
			}

			if failure := handle(ctx, log, event); failure != nil {
				return failure
			}
		}
	}
}
