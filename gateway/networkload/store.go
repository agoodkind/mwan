package networkload

import (
	"reflect"
	"sync"

	"goodkind.io/mwan/gateway/networkjson"
)

// Store retains the current validated network document. Callers must
// treat returned snapshots as read only.
type Store struct {
	path      string
	schemaDir string
	mu        sync.RWMutex
	current   *networkjson.Config
}

// NewStore validates the initial network document. Later reloads use the
// same document path and schema directory.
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

	return &Store{path: path, schemaDir: schemaDir, current: current}, nil
}

// Current returns the current validated document. Callers may continue
// reading a snapshot while the daemon validates an edit.
//
// A module reading the first snapshot can finish reconciling its mapping
// after a reload. The next read returns the replacement mapping.
//
//	Destination in the first snapshot   fd00:10:1::10
//	Destination after the reload        fd00:10:2::12
func (s *Store) Current() *networkjson.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.current
}

// Reload replaces the current document when a valid edit changes its settings.
// An invalid edit leaves the current document in use.
//
// For example, the daemon accepts an edit that assigns a different IPv6
// address to an NPTv6 mapping. It rejects an edit with an invalid address.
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

// Restore reinstates the previous document when the daemon cannot apply
// a valid edit.
//
// For example, a read-only networkd directory can prevent the daemon
// from writing new settings. The daemon restores the previous document.
//
//	Before reload        fd00:10:1::10
//	Validated edit       fd00:10:2::12
//	After a write error  fd00:10:1::10
func (s *Store) Restore(previous *networkjson.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.current = previous
}
