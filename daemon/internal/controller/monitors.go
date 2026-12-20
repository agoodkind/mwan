package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/netif"
)

// MonitorEventHandler handles one kernel event from an interface monitor.
type MonitorEventHandler func(ctx context.Context, log *slog.Logger, ev netif.Event)

type monitorCallback func(context.Context, *slog.Logger, netif.Event) error

var errMonitorCallbackPanic = errors.New("monitor callback panicked")

// StartModuleMonitors starts one netif.Monitor goroutine per interface in
// ifaces during a module's Init pass and routes events through Controller.Run.
//
// Each event dispatches on Controller.Run's event loop so address or link
// callbacks execute after any in-flight Controller.Reconfigure apply or
// rollback completes. Goroutines exit when ctx is cancelled or the monitor
// channel closes; panics in handle are recovered and logged under moduleName.
//
// For example, when an IPv6 address is added on enatt0 during a config reload:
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
	startIfaceMonitors(
		ctx,
		log,
		moduleName,
		ifaces,
		connections,
		func(eventCtx context.Context, eventLog *slog.Logger, event netif.Event) error {
			return env.dispatchMonitorEvent(eventCtx, eventLog, event, handle)
		},
	)
}

func (env *Env) dispatchMonitorEvent(
	ctx context.Context,
	log *slog.Logger,
	event netif.Event,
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

// StartIfaceMonitors starts one netif.Monitor per interface in ifaces. Each
// monitor is drained in its own panic-guarded goroutine that invokes handle for
// every event it receives. The goroutines exit when ctx is cancelled or the
// monitor's event channel closes. moduleName tags the log messages so multiple
// modules using this helper stay distinguishable in the journal.
func StartIfaceMonitors(
	ctx context.Context,
	log *slog.Logger,
	moduleName string,
	ifaces []string,
	connections []interfaceintent.Connection,
	handle MonitorEventHandler,
) {
	startIfaceMonitors(
		ctx,
		log,
		moduleName,
		ifaces,
		connections,
		func(eventCtx context.Context, eventLog *slog.Logger, event netif.Event) error {
			handle(eventCtx, eventLog, event)

			return nil
		},
	)
}

func startIfaceMonitors(
	ctx context.Context,
	log *slog.Logger,
	moduleName string,
	ifaces []string,
	connections []interfaceintent.Connection,
	handle monitorCallback,
) {
	for _, iface := range ifaces {
		monitor := netif.NewMonitor(
			ctx,
			log,
			netif.MonitorConfig{
				Iface:        iface,
				Connection:   connectionForIface(connections, iface),
				ConnectionID: "",
			},
		)
		go func(monitoredIface string, monitored *netif.Monitor) {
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
	monitor *netif.Monitor,
	handle monitorCallback,
) error {
	log = log.With("monitor_iface", iface)

	for {
		select {
		case <-ctx.Done():
			log.DebugContext(ctx, moduleName+": monitor drain exiting")

			return nil
		case event, ok := <-monitor.Events:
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
