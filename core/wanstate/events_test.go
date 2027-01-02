package wanstate

import (
	"testing"
	"time"
)

func TestStore_EventFanOutAndUnsubscribe(t *testing.T) {
	t.Parallel()
	store := New()

	sub1, unsub1 := store.SubscribeEvents()
	sub2, unsub2 := store.SubscribeEvents()
	defer unsub2()

	store.NotifyHealthTransition("enwan0", HealthHealthy, HealthUnhealthy)
	store.PublishHealthTransition(HealthTransition{
		Iface:    "enwan1",
		Family:   "ipv6",
		Previous: HealthUnhealthy,
		Current:  HealthHealthy,
	})
	store.PublishConfigChanged("hash-old", "hash-new")

	for idx, ch := range []<-chan Event{sub1, sub2} {
		first := readEvent(t, ch)
		if first.Kind != EventHealthTransition || first.HealthTransition == nil {
			t.Fatalf("sub %d first event = %+v, want health transition", idx+1, first)
		}

		if first.HealthTransition.Iface != "enwan0" ||
			first.HealthTransition.Previous != HealthHealthy ||
			first.HealthTransition.Current != HealthUnhealthy {
			t.Fatalf("sub %d first transition = %+v", idx+1, first.HealthTransition)
		}

		second := readEvent(t, ch)
		if second.Kind != EventHealthTransition || second.HealthTransition == nil {
			t.Fatalf("sub %d second event = %+v, want health transition", idx+1, second)
		}

		if second.HealthTransition.Iface != "enwan1" ||
			second.HealthTransition.Family != "ipv6" ||
			second.HealthTransition.Previous != HealthUnhealthy ||
			second.HealthTransition.Current != HealthHealthy {
			t.Fatalf("sub %d second transition = %+v", idx+1, second.HealthTransition)
		}

		third := readEvent(t, ch)
		if third.Kind != EventConfigChanged || third.ConfigChange == nil {
			t.Fatalf("sub %d third event = %+v, want config changed", idx+1, third)
		}

		if third.ConfigChange.OldHash != "hash-old" || third.ConfigChange.NewHash != "hash-new" {
			t.Fatalf("sub %d third config change = %+v", idx+1, third.ConfigChange)
		}
	}

	// Unsubscribing sub1 closes its channel, is idempotent, and leaves sub2 active.
	unsub1()
	unsub1()
	if _, ok := <-sub1; ok {
		t.Fatal("unsubscribed channel stayed open")
	}

	store.PublishConfigChanged("hash-new", "hash-third")
	fourth := readEvent(t, sub2)
	if fourth.Kind != EventConfigChanged || fourth.ConfigChange == nil ||
		fourth.ConfigChange.NewHash != "hash-third" {
		t.Fatalf("sub2 after sub1 unsubscribe = %+v", fourth)
	}

	unsub2()
	store.mu.RLock()
	remaining := len(store.eventSubscribers)
	store.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("remaining event subscribers = %d, want 0", remaining)
	}
}

func readEvent(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("event channel closed unexpectedly")
		}

		return ev
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for wanstate event")

		return Event{}
	}
}
