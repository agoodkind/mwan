package wanconfig

import (
	"context"
	"fmt"
	"log/slog"
)

// Publisher is the one capability this package needs from the management
// datastore: replace the owned subtrees with the given items in a single
// transaction. The linux daemon satisfies it with the sysrepo binding; tests
// satisfy it with a recorder. Keeping the dependency at this boundary keeps
// the whole package portable and testable on every platform.
type Publisher interface {
	ReplaceConfig(ctx context.Context, ownedPaths []string, items []Item) error
}

// Publish projects gateway into YANG path-value items and replaces the
// owned datastore subtrees in a single transaction through pub.
//
// Daemon startup and reload invoke Publish after loading configuration.
// Errors are logged and returned so the caller can decide whether to fail or
// continue serving traffic.
//
// Example:
//
//	After SIGHUP reload adds provider enatt1, Publish replaces
//	/ietf-interfaces:interfaces, /ietf-nat:nat, and
//	/goodkind-mwan-steering:daemon.
func Publish(ctx context.Context, log *slog.Logger, pub Publisher, gateway Gateway) error {
	items, err := ConfigItems(gateway)
	if err != nil {
		log.ErrorContext(ctx, "wanconfig: projection failed", "err", err)

		return fmt.Errorf("wanconfig: project configuration: %w", err)
	}

	if err := pub.ReplaceConfig(ctx, OwnedPaths, items); err != nil {
		log.ErrorContext(ctx, "wanconfig: publish failed", "err", err, "items", len(items))

		return fmt.Errorf("wanconfig: publish configuration: %w", err)
	}

	log.InfoContext(
		ctx,
		"wanconfig: configuration published",
		"members",
		len(gateway.Members),
		"items",
		len(items),
	)

	return nil
}
