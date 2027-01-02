package sysrepo

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/restconf"
)

// DatastoreAdapter wraps a sysrepo Publisher to satisfy
// core/restconf.DatastorePublisher.
type DatastoreAdapter struct {
	pub Publisher
}

// OpenDatastore opens a sysrepo connection wrapped to satisfy
// core/restconf.DatastorePublisher.
//
// Callers use OpenDatastore to pass a live libsysrepo session into core
// RESTCONF services without importing sysrepo types from core packages.
//
// Example:
//
//	On a host with libsysrepo available, OpenDatastore returns a connected
//	DatastoreAdapter that satisfies core/restconf.DatastorePublisher.
func OpenDatastore(log *slog.Logger) (*DatastoreAdapter, error) {
	pub, err := New(log)
	if err != nil {
		return nil, err
	}

	return &DatastoreAdapter{pub: pub}, nil
}

var _ restconf.DatastorePublisher = (*DatastoreAdapter)(nil)

// SendNotification publishes an asynchronous YANG notification.
//
// Core RESTCONF callers use SendNotification to emit telemetry or state
// events to subscribed clients.
//
// Example:
//
//	Publishing a valid notification returns nil when sysrepo accepts it.
func (a *DatastoreAdapter) SendNotification(
	ctx context.Context,
	path string,
	items []restconf.Item,
) error {
	if err := a.pub.SendNotification(ctx, path, toSysrepoItems(items)); err != nil {
		slog.WarnContext(ctx, "sysrepo send notification failed", "path", path, "err", err)

		return fmt.Errorf("sysrepo send notification %s: %w", path, err)
	}

	return nil
}

// ReplaceItems replaces datastore items under deletePaths.
//
// Core RESTCONF callers use ReplaceItems to publish full snapshots atomically.
//
// Example:
//
//	Replacing an owned path set returns nil when sysrepo applies the edit.
func (a *DatastoreAdapter) ReplaceItems(
	ctx context.Context,
	datastore restconf.Datastore,
	deletePaths []string,
	items []restconf.Item,
) error {
	if err := a.pub.ReplaceItems(
		ctx,
		Datastore(datastore),
		deletePaths,
		toSysrepoItems(items),
	); err != nil {
		slog.WarnContext(ctx, "sysrepo replace items failed", "datastore", datastore, "err", err)

		return fmt.Errorf("sysrepo replace items %s: %w", datastore, err)
	}

	return nil
}

// RegisterProvider registers an operational data provider callback.
//
// Core RESTCONF callers register callbacks to serve live operational state.
//
// Example:
//
//	Registering a provider for "/ietf-interfaces:*" returns nil on success.
func (a *DatastoreAdapter) RegisterProvider(
	ctx context.Context,
	module string,
	xpath string,
	provider restconf.ProviderFunc,
) error {
	if err := a.pub.RegisterProvider(
		ctx,
		module,
		xpath,
		func(reqCtx context.Context, reqXPath string) ([]Item, error) {
			items, err := provider(reqCtx, reqXPath)
			if err != nil {
				return nil, err
			}

			return toSysrepoItems(items), nil
		},
	); err != nil {
		slog.WarnContext(
			ctx,
			"sysrepo register provider failed",
			"module",
			module,
			"xpath",
			xpath,
			"err",
			err,
		)

		return fmt.Errorf("sysrepo register provider %s %s: %w", module, xpath, err)
	}

	return nil
}

// OwnModule takes ownership of a YANG module for publishing.
//
// The daemon calls OwnModule during startup before registering operational
// providers for a module in sysrepo.
//
// Example:
//
//	Owning "ietf-interfaces" returns nil when sysrepo grants operational
//	ownership to the daemon session.
func (a *DatastoreAdapter) OwnModule(ctx context.Context, module string) error {
	if err := a.pub.OwnModule(ctx, module); err != nil {
		slog.WarnContext(ctx, "sysrepo own module failed", "module", module, "err", err)

		return fmt.Errorf("sysrepo own module %s: %w", module, err)
	}

	return nil
}

// Close closes the underlying sysrepo publisher connection.
//
// Callers defer Close after OpenDatastore succeeds to release C library
// resources.
//
// Example:
//
//	Closing an open adapter returns nil once sysrepo disconnects cleanly.
func (a *DatastoreAdapter) Close() error {
	if err := a.pub.Close(); err != nil {
		slog.Warn("sysrepo close failed", "err", err)

		return fmt.Errorf("sysrepo close: %w", err)
	}

	return nil
}

func toSysrepoItems(items []restconf.Item) []Item {
	out := make([]Item, len(items))
	for idx, item := range items {
		out[idx] = Item{Path: item.Path, Value: item.Value}
	}

	return out
}
