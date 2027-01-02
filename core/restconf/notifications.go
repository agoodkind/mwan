package restconf

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"goodkind.io/mwan/core/wanconfig"
	"goodkind.io/mwan/core/wanstate"
)

const (
	notifHealthPath = "/" + steeringPrefix + ":health-transition"
	notifTierPath   = "/" + steeringPrefix + ":tier-change"

	// Drop notifications when the queue fills. Readers can query current
	// datastore state.
	notifyQueueDepth = 16

	notifySendTimeout = 5 * time.Second
)

type surfaceEvent struct {
	path  string
	items []Item
}

// SurfaceNotifier buffers health-transition and tier-change notifications for
// asynchronous delivery to the management datastore.
type SurfaceNotifier struct {
	log    *slog.Logger
	ifaces map[string]string
	queue  chan surfaceEvent
}

// NewSurfaceNotifier builds a notifier mapping WAN
// keys to interface names.
//
// Callstack: start > restconf > [notifications]
//
// Called by:
//
//	StartSurface (service.go)
//
// What it does:
//  1. Indexes gateway member names to interface
//     names for outgoing event payloads.
//  2. Allocates a bounded queue for asynchronous
//     datastore notification delivery.
//
// Example:
//
//	Health change on WAN member isp1 maps to its
//	configured interface name before queuing.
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
// Callstack: restconf > [HealthTransition]
//
// What it does:
//  1. HealthTransition emits an interface health event
//     when member maps to a published interface name.
//
// Example item:
//
//	Item{Path: "health", Value: "healthy"}
func (n *SurfaceNotifier) HealthTransition(
	member string,
	from wanstate.Health,
	currentHealth wanstate.Health,
) {
	iface, known := n.ifaces[member]
	if !known {
		return
	}

	n.enqueue(surfaceEvent{
		path: notifHealthPath,
		items: []Item{
			{Path: "interface", Value: iface},
			{Path: "health", Value: string(currentHealth)},
			{Path: "previous-health", Value: string(from)},
		},
	})
}

// TierChange enqueues an active steering tier change notification.
//
// Callstack: restconf > [TierChange]
//
// What it does:
//  1. TierChange pushes the old and new active tier
//     numbers onto the notification queue.
//
// Example item:
//
//	Item{Path: "active-tier", Value: "1"}
func (n *SurfaceNotifier) TierChange(from uint8, activeTier uint8) {
	n.enqueue(surfaceEvent{
		path: notifTierPath,
		items: []Item{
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
// pub until ctx is canceled.
//
// Callstack: restconf > [StartNotifierSender]
//
// What it does:
//  1. Starts one background sender goroutine with
//     panic recovery and returns a done channel that
//     closes when the goroutine exits.
//
// Example event path:
//
//	"/ietf-interfaces:interfaces/interface[name='wan0']/oper-status"
func StartNotifierSender(
	ctx context.Context,
	log *slog.Logger,
	notifier *SurfaceNotifier,
	pub Notifier,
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

func (n *SurfaceNotifier) run(ctx context.Context, pub Notifier) {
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
