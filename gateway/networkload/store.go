package networkload

import (
	"reflect"
	"sync"

	"goodkind.io/mwan/gateway/networkjson"
)

// Store publishes immutable snapshots of validated network documents.
type Store struct {
	path      string
	schemaDir string
	mu        sync.RWMutex
	current   *networkjson.Config
}

// NewStore reads and validates the initial document.
//
// The store uses the same schema directory for later reloads.
//
//	store, err := NewStore("/etc/mwan/network.json", "/usr/local/share/wanconfig/yang")
//	if err != nil {
//		return fmt.Errorf("load gateway network document: %w", err)
//	}
func NewStore(path, schemaDir string) (*Store, error) {
	current, err := Load(path, schemaDir)
	if err != nil {
		return nil, err
	}

	return &Store{path: path, schemaDir: schemaDir, current: current}, nil
}

// Current returns the last validated snapshot.
//
// Readers can keep using this document while the store reloads.
//
//	snapshot := store.Current()
//	if id, found := snapshot.ConnectionIDs["wan0"]; found {
//		log.Info("loaded WAN connection", "id", id)
//	}
func (s *Store) Current() *networkjson.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.current
}

// Reload keeps the previous snapshot when validation fails.
//
// A successful read replaces the snapshot if its contents changed.
//
// Replacing the internal address in an NPTv6 mapping makes Reload report a
// change. An invalid IPv6 address leaves the old mapping available.
//
//	if changed, err := store.Reload(); err != nil {
//		log.Warn("network document rejected", "err", err)
//	} else if changed {
//		log.Info("network document changed")
//	}
func (s *Store) Reload() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := Load(s.path, s.schemaDir)
	if err != nil {
		return false, err
	}

	if reflect.DeepEqual(s.current, next) {
		return false, nil
	}

	s.current = next

	return true, nil
}

// Restore reinstates a previously validated snapshot.
//
// The daemon calls Restore when it cannot apply a reloaded document.
//
//	previous := store.Current()
//	if _, err := store.Reload(); err != nil {
//		return err
//	}
//	if _, err := writeInterfaceConfig(ctx, log, store.Current()); err != nil {
//		store.Restore(previous)
//		return err
//	}
func (s *Store) Restore(previous *networkjson.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.current = previous
}
