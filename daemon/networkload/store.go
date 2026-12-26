package networkload

import (
	"reflect"
	"sync"

	"goodkind.io/mwan/daemon/networkjson"
)

// Snapshot pairs a validated network document with the SHA-256 hex digest of
// the raw bytes read from disk.
type Snapshot struct {
	Config *networkjson.Config
	Hash   string
}

// Store retains a validated network document and its raw-file SHA-256 digest.
// Callers must treat returned snapshots as read only.
type Store struct {
	path        string
	schemaDir   string
	mu          sync.RWMutex
	current     *networkjson.Config
	currentHash string
}

// NewStore validates an initial network document. Reloads reuse its
// document path and schema directory.
//
// A gateway installation uses these paths.
//
//	Network document  /etc/mwan/network.json
//	Schema directory  /usr/local/share/wanconfig/yang
func NewStore(path, schemaDir string) (*Store, error) {
	current, hash, err := LoadWithHash(path, schemaDir)
	if err != nil {
		return nil, err
	}

	return &Store{
		path:        path,
		schemaDir:   schemaDir,
		mu:          sync.RWMutex{},
		current:     current,
		currentHash: hash,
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

// CurrentHash returns the SHA-256 hex digest of the raw network.json bytes
// currently committed in Store.
//
// Callers such as GetConfigState use CurrentHash to verify which file bytes
// mwan-daemon loaded in memory without re-reading disk.
//
// Example:
//
//	After a failed SIGHUP reload, CurrentHash still returns the previous
//	valid network.json digest.
func (s *Store) CurrentHash() string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.currentHash
}

// Snapshot returns both the active config and its SHA-256 hex digest
// atomically.
//
// Reload callers capture a Snapshot before committing changes so a rollback
// restores both values together.
//
// Example:
//
//	If controller reconfiguration fails, Restore receives the captured
//	Snapshot and reinstates both config and hash.
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return Snapshot{
		Config: s.current,
		Hash:   s.currentHash,
	}
}

// Read loads and validates the network document from disk without mutating
// Store.
//
// Splitting Read from Commit lets reload validate the candidate document and
// check restart-only settings before changing active daemon state.
//
// Example:
//
//	When /etc/mwan/network.json contains a syntax error, Read returns an
//	error and Store keeps its prior config and hash untouched.
func (s *Store) Read() (Snapshot, error) {
	next, hash, err := LoadWithHash(s.path, s.schemaDir)
	if err != nil {
		return Snapshot{Config: nil, Hash: ""}, err
	}

	return Snapshot{
		Config: next,
		Hash:   hash,
	}, nil
}

// Commit installs a validated config and its SHA-256 hex digest into Store.
// It reports whether the decoded configuration changed.
//
// Updating the hash even when only comments changed keeps CurrentHash aligned
// with the loaded file while preserving comment-only no-op detection.
//
// Example:
//
//	After Read returns a valid document, Commit swaps in the new config and
//	records its SHA-256 digest.
func (s *Store) Commit(cfg *networkjson.Config, hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := !reflect.DeepEqual(s.current, cfg)
	if changed {
		s.current = cfg
	}

	s.currentHash = hash

	return changed
}

// Reload replaces its current document when a valid edit changes settings.
// An invalid edit leaves existing settings and hash in use.
//
// mwan-daemon accepts a different valid IPv6 address for an NPTv6 mapping.
// It rejects an invalid address.
//
//	Current mapping destination    fd00:10:1::10
//	Accepted mapping destination:  fd00:10:2::12
//	Rejected mapping destination:  fd00:10:2::zz
func (s *Store) Reload() (bool, error) {
	next, err := s.Read()
	if err != nil {
		return false, err
	}

	return s.Commit(next.Config, next.Hash), nil
}

// Restore reinstates a previous snapshot when mwan-daemon cannot apply
// a valid edit.
//
// A failing dataplane or interface reconciliation can prevent mwan-daemon
// from applying new settings. mwan-daemon then restores its previous document
// and hash.
//
//	Before reload        fd00:10:1::10
//	Validated edit       fd00:10:2::12
//	After apply error    fd00:10:1::10
func (s *Store) Restore(previous Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.current = previous.Config
	s.currentHash = previous.Hash
}
