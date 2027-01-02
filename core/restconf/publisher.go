package restconf

import (
	"context"
	"log/slog"

	"goodkind.io/mwan/core/wanconfig"
)

// Datastore identifies a management datastore targeted by a publish call.
type Datastore string

const (
	// DatastoreRunning is the active running configuration datastore.
	DatastoreRunning Datastore = "running"
	// DatastoreStartup is the configuration datastore loaded on boot.
	DatastoreStartup Datastore = "startup"
	// DatastoreOperational is the read-only operational datastore.
	DatastoreOperational Datastore = "operational"
)

// Item is one YANG path-value pair shared with core/wanconfig.
type Item = wanconfig.Item

// ProviderFunc computes operational items under xpath when a read arrives.
type ProviderFunc func(ctx context.Context, xpath string) ([]Item, error)

// Notifier sends asynchronous YANG notifications to the datastore.
type Notifier interface {
	SendNotification(ctx context.Context, path string, items []Item) error
}

// DatastorePublisher is the narrow datastore boundary required by RESTCONF
// publication, live-state providers, and notifications.
type DatastorePublisher interface {
	Notifier
	ReplaceItems(ctx context.Context, ds Datastore, deletePaths []string, items []Item) error
	RegisterProvider(ctx context.Context, module string, xpath string, fn ProviderFunc) error
	OwnModule(ctx context.Context, module string) error
	Close() error
}

// DatastoreOpener connects to a management datastore for one Surface session.
type DatastoreOpener func(log *slog.Logger) (DatastorePublisher, error)
