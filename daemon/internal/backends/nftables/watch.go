package nftables

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/nftables"
	"goodkind.io/mwan/core/controller"
)

const defaultNFTMonitorRetryDelay = 2 * time.Second

var errNFTMonitorChannelClosed = errors.New("nftables monitor channel closed")

// Watcher implements controller.NftWatcher using
// google/nftables netlink monitoring.
type Watcher struct{}

// NewWatcher creates an nftables deletion watcher.
//
// Callstack: start > runtime > [nftables] > netlink
//
// Called by:
//
//	daemon runtime controller setup.
//
// What it does:
//  1. Returns a Watcher that opens nftables monitors
//     when kernel modules watch owned tables.
//
// Example:
//
//	Runtime passes NewWatcher to controller.Config so
//	firewall, steering, and npt detect external table
//	deletions.
func NewWatcher() Watcher {
	return Watcher{}
}

// Watch opens an nftables netlink monitor and
// invokes req.OnMatch when a matching table or chain
// is deleted.
//
// Callstack: module > controller > [nftables] > nl
//
// Called by:
//
//	core/kernel firewall, steering, and npt modules.
//
// Calls:
//   - WatchNFTChanges (watch.go)
//
// What it does:
//  1. Adapts controller.NFTWatchRequest to
//     NFTWatchConfig and runs WatchNFTChanges until
//     ctx cancels.
//
// Example:
//
//	When an external nft flush deletes inet filter,
//	Watch invokes req.OnMatch with TableName "filter".
func (Watcher) Watch(
	ctx context.Context,
	log *slog.Logger,
	req controller.NFTWatchRequest,
) {
	WatchNFTChanges(
		ctx,
		log,
		NFTWatchConfig{
			Name: req.Name,
			MatchTable: func(table *nftables.Table) bool {
				if table == nil || req.MatchTable == nil {
					return false
				}

				return req.MatchTable(table.Name, uint8(table.Family))
			},
			RetryDelay: req.RetryDelay,
			OnMatch: func(event *nftables.MonitorEvent) {
				if req.OnMatch == nil || event == nil {
					return
				}

				var out controller.NFTDeleteEvent
				switch data := event.Data.(type) {
				case *nftables.Table:
					out.TableName = data.Name
					out.TableFamily = uint8(data.Family)
				case *nftables.Chain:
					out.ChainName = data.Name
					if data.Table != nil {
						out.TableName = data.Table.Name
						out.TableFamily = uint8(data.Table.Family)
					}
				}

				req.OnMatch(out)
			},
		},
	)
}

// NFTWatchConfig configures WatchNFTChanges for a
// module that owns one or more nftables tables.
type NFTWatchConfig struct {
	Name       string
	MatchTable func(*nftables.Table) bool
	RetryDelay time.Duration
	OnMatch    func(event *nftables.MonitorEvent)
}

// WatchNFTChanges opens a dedicated nftables netlink
// monitor and invokes cfg.OnMatch on matching table
// or chain deletions.
//
// Callstack: module > [nftables] > netlink monitor
//
// Called by:
//
//	Watcher.Watch (watch.go)
//
// Calls:
//   - runNFTMonitor (watch.go)
//
// What it does:
//  1. Loops until ctx cancels, reopening the monitor
//     after cfg.RetryDelay on channel or dial errors.
//  2. Ignores rule deletes and create events to avoid
//     reconcile feedback loops.
//
// Example:
//
//	Steering calls WatchNFTChanges to detect when an
//	nft reload deletes the inet steering table.
func WatchNFTChanges(
	ctx context.Context,
	log *slog.Logger,
	cfg NFTWatchConfig,
) {
	retryDelay := cfg.RetryDelay
	if retryDelay <= 0 {
		retryDelay = defaultNFTMonitorRetryDelay
	}

	log = log.With("goroutine", "nft-watch")
	log.DebugContext(ctx, cfg.Name+": nft-watch starting")

	for ctx.Err() == nil {
		err := runNFTMonitor(ctx, log, cfg)
		if ctx.Err() != nil {
			log.DebugContext(ctx, cfg.Name+": nft-watch exiting (ctx done)")

			return
		}

		log.WarnContext(
			ctx,
			cfg.Name+": nft monitor ended; retrying",
			"err",
			err,
			"retry_in",
			retryDelay.String(),
		)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryDelay):
		}
	}
}

// SubscribeNFTEvents opens a dedicated nftables
// netlink ruleset monitor and returns its event
// channel with a drain-and-close function.
//
// Callstack: watch > [nftables] > google/nftables
//
// Called by:
//
//	runNFTMonitor (watch.go)
//	firewall netns tests
//
// What it does:
//  1. Opens an nftables netlink connection and
//     registers a ruleset monitor.
//  2. Returns a close function that closes the
//     monitor and drains events to avoid goroutine
//     leaks.
//
// Example:
//
//	Tests call SubscribeNFTEvents to observe table
//	deletion notifications during netns checks.
func SubscribeNFTEvents(
	ctx context.Context,
	log *slog.Logger,
	name string,
) (<-chan *nftables.MonitorEvent, func(), error) {
	conn, err := nftables.New()
	if err != nil {
		log.WarnContext(ctx, name+": nft monitor open conn failed", "err", err)

		return nil, nil, fmt.Errorf("nftables.New: %w", err)
	}

	monitor := nftables.NewMonitor(
		nftables.WithMonitorAction(nftables.MonitorActionAny),
		nftables.WithMonitorObject(nftables.MonitorObjectRuleset),
	)
	events, err := conn.AddMonitor(monitor)
	if err != nil {
		log.WarnContext(ctx, name+": nft AddMonitor failed", "err", err)

		return nil, nil, fmt.Errorf("nftables AddMonitor: %w", err)
	}

	return events, func() {
		if err := monitor.Close(); err != nil {
			log.WarnContext(ctx, name+": nft monitor close failed", "err", err)
		}

		for discarded := range events {
			_ = discarded
		}
	}, nil
}

func runNFTMonitor(
	ctx context.Context,
	log *slog.Logger,
	cfg NFTWatchConfig,
) error {
	events, closeMonitor, err := SubscribeNFTEvents(ctx, log, cfg.Name)
	if err != nil {
		return err
	}
	defer closeMonitor()

	log.DebugContext(ctx, cfg.Name+": nft monitor established")

	for {
		select {
		case <-ctx.Done():
			log.WarnContext(ctx, cfg.Name+": nft monitor stopping", "err", ctx.Err())

			return fmt.Errorf("%s: nft monitor stopping: %w", cfg.Name, ctx.Err())
		case event, ok := <-events:
			if !ok {
				return errNFTMonitorChannelClosed
			}

			handleNFTEvent(ctx, log, cfg, event)
		}
	}
}

func handleNFTEvent(
	ctx context.Context,
	log *slog.Logger,
	cfg NFTWatchConfig,
	event *nftables.MonitorEvent,
) {
	if event == nil {
		log.WarnContext(ctx, cfg.Name+": nft monitor delivered a nil event")

		return
	}

	if event.Error != nil {
		log.WarnContext(ctx, cfg.Name+": nft monitor event error", "err", event.Error)

		return
	}

	if !NFTEventDeletesTable(event, cfg.MatchTable) {
		return
	}

	if cfg.OnMatch != nil {
		cfg.OnMatch(event)
	}
}

// NFTEventDeletesTable reports whether event deletes
// a matching table or a chain inside one.
//
// Callstack: watch > [nftables] > filter
//
// Called by:
//
//	handleNFTEvent (watch.go)
//
// What it does:
//  1. Returns true only for DelTable events matching
//     match or DelChain events in a matching table.
//
// Example:
//
//	Passing DelChain for inet filter returns true
//	when match selects the inet filter table.
func NFTEventDeletesTable(
	event *nftables.MonitorEvent,
	match func(*nftables.Table) bool,
) bool {
	if event == nil || match == nil {
		return false
	}

	switch data := event.Data.(type) {
	case *nftables.Table:
		return event.Type == nftables.MonitorEventTypeDelTable && match(data)
	case *nftables.Chain:
		return event.Type == nftables.MonitorEventTypeDelChain && match(data.Table)
	default:
		return false
	}
}
