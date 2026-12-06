package commandline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

var errOwnershipObserverPanicked = errors.New("ownership observer panicked")

func manageOwnershipObservers(
	ctx context.Context,
	log *slog.Logger,
	store *wanstate.Store,
	connections []interfaceintent.Connection,
	cancel context.CancelCauseFunc,
) (func([]interfaceintent.Connection), func()) {
	stop := startOwnershipObservers(ctx, log, store, connections, cancel)
	replace := func(next []interfaceintent.Connection) {
		if reflect.DeepEqual(connections, next) {
			return
		}

		stop()
		connections = next
		stop = startOwnershipObservers(ctx, log, store, connections, cancel)
	}

	return replace, func() { stop() }
}

func startOwnershipObservers(
	ctx context.Context,
	log *slog.Logger,
	store *wanstate.Store,
	connections []interfaceintent.Connection,
	cancel context.CancelCauseFunc,
) func() {
	ctx, stop := context.WithCancel(ctx)
	store.SetConnections(connections)

	var observers sync.WaitGroup

	for i := range connections {
		connection := connections[i]
		config := netif.MonitorConfig{
			Iface:        connection.Name,
			ConnectionID: connection.ID.String(),
			Connection:   nil,
		}
		if connection.Link != nil {
			config.Connection = &connection
		}

		monitor := netif.NewMonitor(ctx, log, config)
		observers.Go(func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					err := fmt.Errorf(
						"ownership observer %s panicked: %w",
						connection.ID,
						errOwnershipObserverPanicked,
					)
					log.ErrorContext(
						ctx,
						"ifmgr: ownership observer panicked",
						"connection",
						connection.ID.String(),
						"recovered",
						recovered,
						"err",
						err,
					)
					cancel(err)
				}
			}()

			for {
				select {
				case <-ctx.Done():
					return
				case event := <-monitor.Events:
					store.RecordObservation(event)
				}
			}
		})
	}

	return func() {
		stop()
		observers.Wait()
	}
}
