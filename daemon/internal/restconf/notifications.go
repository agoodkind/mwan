package restconf

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

const (
	notifHealthPath = "/" + steeringPrefix + ":health-transition"
	notifTierPath   = "/" + steeringPrefix + ":tier-change"

	// Drop notifications when the queue fills. Readers can query current datastore
	// state.
	notifyQueueDepth = 16

	notifySendTimeout = 5 * time.Second
)

type surfaceEvent struct {
	path  string
	items []yangpub.Item
}

// SurfaceNotifier buffers health-transition and tier-change notifications for
// asynchronous delivery to sysrepo.
type SurfaceNotifier struct {
	log *slog.Logger
	// Use interface names to identify notifications in the datastore.
	ifaces map[string]string
	queue  chan surfaceEvent
}

// NewSurfaceNotifier builds a notifier mapping WAN keys to interface names.
//
// Surface startup and the wanconfig selftest create one SurfaceNotifier before
// registering it as a wanstate observer.
//
// Example:
//
//	Creating a notifier for gateway members maps each member key to its Linux
//	interface name before emitting health transitions.
func NewSurfaceNotifier(log *slog.Logger, gateway wanconfig.Gateway) *SurfaceNotifier {
	ifaces := make(map[string]string, len(gateway.Members))
	for _, member := range gateway.Members {
		ifaces[member.Name] = member.Iface
	}

	return &SurfaceNotifier{
		log:    log,
		ifaces: ifaces,
		queue:  make(chan surfaceEvent, notifyQueueDepth),
	}
}

// HealthTransition enqueues a health state change notification for member when
// member belongs to the published gateway tree.
//
// wanstate calls HealthTransition after a probe verdict changes. Events are
// dropped with a warning when the notification queue is full.
//
// Example:
//
//	When uplink enatt0 transitions from healthy to unhealthy, HealthTransition
//	enqueues a /goodkind-mwan-steering:health-transition notification.
func (n *SurfaceNotifier) HealthTransition(
	member string,
	from wanstate.Health,
	currentHealth wanstate.Health,
) {
	iface, known := n.ifaces[member]
	if !known {
		// Only members in the published tree can emit health notifications.
		return
	}

	n.enqueue(surfaceEvent{
		path: notifHealthPath,
		items: []yangpub.Item{
			{Path: "interface", Value: iface},
			{Path: "health", Value: string(currentHealth)},
			{Path: "previous-health", Value: string(from)},
		},
	})
}

// TierChange enqueues an active steering tier change notification.
//
// wanstate calls TierChange when routing moves traffic between tiers. Events
// are dropped with a warning when the notification queue is full.
//
// Example:
//
//	When active routing shifts from tier 0 to tier 1, TierChange enqueues a
//	/goodkind-mwan-steering:tier-change notification.
func (n *SurfaceNotifier) TierChange(from uint8, activeTier uint8) {
	n.enqueue(surfaceEvent{
		path: notifTierPath,
		items: []yangpub.Item{
			{Path: "active-tier", Value: strconv.FormatUint(uint64(activeTier), 10)},
			{Path: "previous-tier", Value: strconv.FormatUint(uint64(from), 10)},
		},
	})
}

func (n *SurfaceNotifier) enqueue(event surfaceEvent) {
	select {
	case n.queue <- event:
	default:
		n.log.Warn("wanconfig: notification queue full; event dropped", "path", event.path)
	}
}

// StartNotifierSender launches the goroutine that drains notifier events into
// sysrepo until ctx is canceled.
//
// Callers wait on the returned channel before closing the datastore connection
// because sysrepo uses the connection until each send returns.
//
// Example:
//
//	Starting the sender drains queued health transitions into sysrepo without
//	blocking controller reconciliation.
func StartNotifierSender(
	ctx context.Context,
	log *slog.Logger,
	notifier *SurfaceNotifier,
	pub yangpub.Notifier,
) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					ctx,
					"wanconfig: notifier panicked; transitions stop streaming",
					"err",
					fmt.Sprint(recovered),
				)
			}
		}()
		notifier.run(ctx, pub)
	}()

	return done
}

func (n *SurfaceNotifier) run(ctx context.Context, pub yangpub.Notifier) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-n.queue:
			sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
			if err := pub.SendNotification(sendCtx, event.path, event.items); err != nil {
				n.log.ErrorContext(
					sendCtx,
					"wanconfig: notification send failed",
					"path",
					event.path,
					"err",
					err,
				)
			}

			cancel()
		}
	}
}
