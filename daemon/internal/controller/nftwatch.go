package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/nftables"
)

const defaultNFTMonitorRetryDelay = 2 * time.Second

var errNFTMonitorChannelClosed = errors.New("nftables monitor channel closed")

// NFTWatchConfig configures WatchNFTChanges for a module that owns one or more
// nftables tables.
type NFTWatchConfig struct {
	// Name identifies the owning module in log messages.
	Name string
	// MatchTable reports whether a deleted table or the parent table of a
	// deleted chain belongs to the owning module.
	MatchTable func(*nftables.Table) bool
	// RetryDelay is the backoff before reopening the monitor after an error or
	// closed channel. Zero uses the 2 second default.
	RetryDelay time.Duration
	// OnMatch handles each matching delete event after NFTEventDeletesTable
	// returns true.
	OnMatch func(event *nftables.MonitorEvent)
}

// WatchNFTChanges opens a dedicated nftables netlink monitor and invokes
// cfg.OnMatch whenever a table or chain matching cfg.MatchTable is deleted.
//
// It retries on connection or channel failures after cfg.RetryDelay until ctx
// is canceled. Rule deletes and create events are ignored so a module's own
// reconciliation cannot trigger a feedback loop.
//
// Example:
//
//	The steering module calls WatchNFTChanges to detect when an nft reload
//	deletes the inet steering table or chain and request reconciliation.
func WatchNFTChanges(ctx context.Context, log *slog.Logger, cfg NFTWatchConfig) {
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

// SubscribeNFTEvents opens a dedicated nftables netlink monitor for ruleset
// events and returns its event channel together with a close function that
// closes the monitor and drains remaining buffered events.
//
// Callers must invoke the returned close function when stopping the monitor so
// the forwarding goroutine inside google/nftables cannot block on the channel.
//
// Example:
//
//	events, closeMonitor, err := controller.SubscribeNFTEvents(ctx, log, "firewall")
//	if err == nil {
//	    defer closeMonitor()
//	    for event := range events {
//	        _ = event
//	    }
//	}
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
		// Do not call monitor.Close() here. AddMonitor cleans up its own
		// failure paths, and when the netlink dial fails it returns before
		// setting the monitor's closer, so Close would call a nil closer and panic.
		log.WarnContext(ctx, name+": nft AddMonitor failed", "err", err)

		return nil, nil, fmt.Errorf("nftables AddMonitor: %w", err)
	}

	return events, func() {
		if err := monitor.Close(); err != nil {
			log.WarnContext(ctx, name+": nft monitor close failed", "err", err)
		}

		// Close the monitor, then drain events until the channel closes.
		// google/nftables runs a forwarding goroutine that blocks sending on
		// the unbuffered events channel; returning without draining can
		// strand it mid-send.
		for discarded := range events {
			_ = discarded
		}
	}, nil
}

func runNFTMonitor(ctx context.Context, log *slog.Logger, cfg NFTWatchConfig) error {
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

// NFTEventDeletesTable reports whether event deletes a table matching match or
// a chain inside a table matching match.
//
// It returns false for rule deletes and create events so module reconciles that
// flush rules or create tables do not retrigger the watch.
//
// Example:
//
//	Passing a MonitorEventTypeDelChain event for table inet filter returns true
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
