package networkload

import (
	"reflect"
	"sync"

	"goodkind.io/mwan/daemon/networkjson"
)

// Store retains a validated network document. Callers must treat
// returned snapshots as read only.
type Store struct {
	path      string
	schemaDir string
	mu        sync.RWMutex
	current   *networkjson.Config
}

// NewStore validates an initial network document. Reloads reuse its
// document path and schema directory.
//
// A gateway installation uses these paths.
//
//	Network document  /etc/mwan/network.json
//	Schema directory  /usr/local/share/wanconfig/yang
func NewStore(path, schemaDir string) (*Store, error) {
	current, err := Load(path, schemaDir)
	if err != nil {
		return nil, err
	}

	return &Store{
		path:      path,
		schemaDir: schemaDir,
		mu:        sync.RWMutex{},
		current:   current,
	}, nil
}

// Current returns a validated document. A caller can keep reading its
// snapshot while mwan-daemon validates an edit.
//
// A module can finish reconciling an earlier mapping after a reload.
// Its next read returns a snapshot with an updated mapping.
//
//	Destination in first snapshot  fd00:10:1::10
//	Destination after reload       fd00:10:2::12
func (s *Store) Current() *networkjson.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.current
}

// Reload replaces its current document when a valid edit changes settings.
// An invalid edit leaves existing settings in use.
//
// mwan-daemon accepts a different valid IPv6 address for an NPTv6 mapping.
// It rejects an invalid address.
//
//	Current mapping destination    fd00:10:1::10
//	Accepted mapping destination:  fd00:10:2::12
//	Rejected mapping destination:  fd00:10:2::zz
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

// Restore reinstates a previous document when mwan-daemon cannot apply
// a valid edit.
//
// A read-only networkd directory can prevent mwan-daemon from writing
// new settings. mwan-daemon then restores its previous document.
//
//	Before reload        fd00:10:1::10
//	Validated edit       fd00:10:2::12
//	After a write error  fd00:10:1::10
func (s *Store) Restore(previous *networkjson.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.current = previous
}
