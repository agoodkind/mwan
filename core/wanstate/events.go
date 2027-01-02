package wanstate

// Event fan-out delivers live health transitions and configuration reload
// hash changes from Store writers to concurrent streaming subscribers such as
// the gRPC WatchEvents RPC.
//
// Example:
//
//	When SIGHUP reloads network.json, PublishConfigChanged fans out the
//	old and new hashes to every active WatchEvents stream without blocking.

import (
	"sync"
	"time"
)

const eventSubscriberBuffer = 64

// EventKind identifies the type of live daemon event delivered to subscribers.
type EventKind string

const (
	// EventHealthTransition marks a committed health verdict change.
	EventHealthTransition EventKind = "health_transition"
	// EventConfigChanged marks a completed configuration reload.
	EventConfigChanged EventKind = "config_changed"
)

// ConfigChange records the previous and active configuration hashes after a
// completed reload.
type ConfigChange struct {
	OldHash string
	NewHash string
}

// Event carries one live daemon event to WatchEvents subscribers.
type Event struct {
	Timestamp        time.Time
	Kind             EventKind
	HealthTransition *HealthTransition
	ConfigChange     *ConfigChange
}

// SubscribeEvents registers a buffered event stream
// and returns an idempotent unsubscribe function.
//
// Callstack: api > WatchEvents > [wanstate]
//
// Called by:
//
//	api.Server.WatchEvents (daemon_rpc.go)
//
// What it does:
//  1. Allocates a buffered channel and stores it
//     under the Store mutex.
//  2. Returns a cleanup closure that removes the
//     subscriber and closes its channel once.
//
// Example:
//
//	Two concurrent mwan-cli watch streams each
//	call SubscribeEvents and receive every live
//	event until their context cancels.
func (s *Store) SubscribeEvents() (<-chan Event, func()) {
	channel := make(chan Event, eventSubscriberBuffer)

	s.mu.Lock()
	if s.eventSubscribers == nil {
		s.eventSubscribers = map[uint64]chan Event{}
	}

	s.nextEventSubscriberID++
	subscriberID := s.nextEventSubscriberID
	s.eventSubscribers[subscriberID] = channel
	s.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			s.mu.Lock()
			if existing, ok := s.eventSubscribers[subscriberID]; ok {
				delete(s.eventSubscribers, subscriberID)
				close(existing)
			}

			s.mu.Unlock()
		})
	}

	return channel, unsubscribe
}

// EventSubscriberCount returns the number of active
// event subscribers currently registered on Store.
//
// Callstack: api > [wanstate]
//
// Called by:
//
//	diagnostics and WatchEvents lifecycle tests
//
// What it does:
//  1. Reads the eventSubscribers map length under
//     Store's read lock.
//
// Example:
//
//	After a WatchEvents stream cancels and runs
//	its deferred unsubscribe, EventSubscriberCount
//	decrements by one.
func (s *Store) EventSubscriberCount() int {
	s.mu.RLock()
	count := len(s.eventSubscribers)
	s.mu.RUnlock()

	return count
}

// PublishConfigChanged fans out a completed reload
// hash transition to every active subscriber.
//
// Callstack: reload > [wanstate] > WatchEvents
//
// Called by:
//
//	runtime.applyNetworkDocument (reload.go)
//
// Calls:
//   - broadcastEvent (events.go)
//
// What it does:
//  1. Stamps the current time on a ConfigChange
//     event carrying oldHash and newHash.
//  2. Delivers the event to all subscribers
//     without blocking the caller.
//
// Example:
//
//	After SIGHUP commits a new network.json,
//	PublishConfigChanged sends both SHA-256
//	hashes to active WatchEvents clients.
func (s *Store) PublishConfigChanged(oldHash string, newHash string) {
	s.broadcastEvent(Event{
		Timestamp:        time.Now(),
		Kind:             EventConfigChanged,
		HealthTransition: nil,
		ConfigChange: &ConfigChange{
			OldHash: oldHash,
			NewHash: newHash,
		},
	})
}

func (s *Store) broadcastEvent(ev Event) {
	s.mu.RLock()

	for _, ch := range s.eventSubscribers {
		select {
		case ch <- ev:
		default:
		}
	}

	s.mu.RUnlock()
}
