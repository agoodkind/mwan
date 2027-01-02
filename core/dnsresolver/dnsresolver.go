// Package dnsresolver manages per-link static DNS
// server and domain ownership with crash-safe
// journaling.
package dnsresolver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path"
	"reflect"
	"sync"
)

// DNS preserves the complete resolved DNSEx server
// tuple.
type DNS struct {
	Family     int32  `json:"family"`
	Address    []byte `json:"address"`
	Port       uint16 `json:"port"`
	ServerName string `json:"server_name"`
}

// Domain preserves a search or routing domain.
type Domain struct {
	Name        string `json:"name"`
	RoutingOnly bool   `json:"routing_only"`
}

// Intent supplies one configured connection and its
// current ready link.
type Intent struct {
	ConnectionID string
	Name         string
	Index        int
	Ready        bool
	DNS          []DNS
	Domains      []Domain
}

// LinkInfo stores live kernel network link identity.
type LinkInfo struct {
	Index    int
	Name     string
	Identity string
}

// ResolvedClient reads and writes per-link DNS and
// domain settings on systemd-resolved.
type ResolvedClient interface {
	DNS(ctx context.Context, index int) ([]DNS, error)
	SetDNS(
		ctx context.Context,
		index int,
		values []DNS,
	) error
	Domains(ctx context.Context, index int) ([]Domain, error)
	SetDomains(
		ctx context.Context,
		index int,
		values []Domain,
	) error
	Close() error
}

// ResolvedOpener opens a ResolvedClient connection
// when resolver changes are required.
type ResolvedOpener func() (ResolvedClient, error)

// LinkLookup observes live link names and ownership
// identities by interface index.
type LinkLookup interface {
	LinkByIndex(index int) (LinkInfo, bool, error)
}

// StateStore reads boot identity and persists the
// resolver ownership journal atomically.
type StateStore interface {
	BootID() (string, error)
	ReadFile(filePath string) ([]byte, error)
	WriteFile(
		filePath string,
		content []byte,
		mode fs.FileMode,
	) (bool, error)
}

// Dependencies supplies host adapters for Ownership.
type Dependencies struct {
	Store  StateStore
	Links  LinkLookup
	Opener ResolvedOpener
}

type resolverValue interface{ DNS | Domain }

type field[T resolverValue] struct {
	Original []T  `json:"original"`
	Pending  *[]T `json:"pending,omitempty"`
	Verified *[]T `json:"verified,omitempty"`
}

type record struct {
	Name     string         `json:"name"`
	Index    int            `json:"index"`
	Identity string         `json:"identity"`
	DNS      *field[DNS]    `json:"dns,omitempty"`
	Domains  *field[Domain] `json:"domains,omitempty"`
}

type journal struct {
	Version int                `json:"version"`
	BootID  string             `json:"boot_id"`
	Links   map[string]*record `json:"links"`
}

// Ownership journals each resolver field before
// applying changes through ResolvedClient.
type Ownership struct {
	mu     sync.Mutex
	path   string
	store  StateStore
	links  LinkLookup
	opener ResolvedOpener
	state  journal
}

var (
	errJournalPathRelative   = errors.New("resolved journal path must be absolute")
	errJournalMultipleValues = errors.New("resolver journal contains multiple JSON values")
	errJournalInvalidMeta    = errors.New("invalid resolver journal metadata")
	errJournalInvalidLink    = errors.New("invalid resolver journal link")
	errLinkIdentityChanged   = errors.New("resolver link identity changed")
	errConnLinkChanged       = errors.New("connection resolver link changed")
	errExternalChangePreserv = errors.New("external resolver change preserved")
	errReadbackDiffers       = errors.New("resolved readback differs")
	errMissingDependency     = errors.New("resolver ownership dependency is nil")
	errLinkNotFound          = errors.New("resolver link not found")
)

const journalFileMode fs.FileMode = 0o600

// NewOwnership loads an absolute journal path
// without modifying resolver settings.
//
// Callstack: start > resolver > [dnsresolver] > store
//
// Called by:
//
//	core/kernel/resolver.New (resolver.go)
//	daemon runtime and systemd tests
//
// Calls:
//   - StateStore.BootID
//   - StateStore.ReadFile
//
// What it does:
//  1. Rejects relative journal paths and nil
//     dependencies.
//  2. Reads boot identity and existing journal JSON,
//     validating metadata and link records.
//  3. Discards saved entries from an older boot and
//     starts an empty journal when no file exists.
//
// Example:
//
//	Startup loads /run/mwan/resolved-journal.json
//	to recover prior DNS servers for wan0 before
//	reconciling new intent.
func NewOwnership(
	journalPath string,
	deps Dependencies,
) (*Ownership, error) {
	if !path.IsAbs(journalPath) {
		return nil, fmt.Errorf("%w: %q", errJournalPathRelative, journalPath)
	}

	if deps.Store == nil || deps.Links == nil || deps.Opener == nil {
		return nil, errMissingDependency
	}

	bootID, err := deps.Store.BootID()
	if err != nil {
		return nil, failure("read boot identity", err)
	}

	owner := &Ownership{
		mu:     sync.Mutex{},
		path:   journalPath,
		store:  deps.Store,
		links:  deps.Links,
		opener: deps.Opener,
		state: journal{
			Version: 1,
			BootID:  bootID,
			Links:   map[string]*record{},
		},
	}

	data, err := deps.Store.ReadFile(journalPath)
	if errors.Is(err, fs.ErrNotExist) {
		return owner, nil
	}

	if err != nil {
		return nil, failure("read resolver journal", err)
	}

	var saved journal
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return nil, failure("decode resolver journal", err)
	}

	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errJournalMultipleValues
		}

		return nil, failure("decode resolver journal remainder", err)
	}

	if saved.Version != 1 || saved.BootID == "" || saved.Links == nil {
		return nil, errJournalInvalidMeta
	}

	for connID, value := range saved.Links {
		if connID == "" || value == nil || value.Index <= 0 ||
			value.Name == "" || value.Identity == "" {
			slog.Warn(
				"resolver journal contains invalid link entry",
				"connection_id",
				connID,
				"err",
				errJournalInvalidLink,
			)

			return nil, fmt.Errorf("%w: %q", errJournalInvalidLink, connID)
		}
	}

	if saved.BootID == owner.state.BootID {
		owner.state = saved
	}

	return owner, nil
}

// Reconcile applies static DNS and domain intent and
// restores journaled values when fields are cleared.
//
// Callstack: loop > resolver > [dnsresolver] > client
//
// Called by:
//
//	resolver worker (core/kernel)
//
// Calls:
//   - Ownership.retireMissingLinks (dnsresolver.go)
//   - ResolvedOpener.Open
//   - Ownership.applyRecord (dnsresolver.go)
//   - Ownership.save (dnsresolver.go)
//
// What it does:
//  1. Drops journal records for links that disappeared
//     or changed identity.
//  2. Opens ResolvedClient only when owned records or
//     ready intents with settings exist.
//  3. Journals prior and pending values before each
//     write, verifies link identity, checks readback,
//     and preserves external changes on release.
//
// Example:
//
//	When DNS server 192.0.2.53 is removed from
//	network.json for enwan0, Reconcile restores
//	the original DNSEx list if unchanged.
func (o *Ownership) Reconcile(
	ctx context.Context,
	intents []Intent,
) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	wanted := make(map[string]Intent, len(intents))
	for _, intent := range intents {
		wanted[intent.ConnectionID] = intent
	}

	if err := o.retireMissingLinks(); err != nil {
		return err
	}

	if len(o.state.Links) == 0 && !hasSettings(intents) {
		return nil
	}

	resolvedClient, err := o.opener()
	if err != nil {
		slog.WarnContext(ctx, "dnsresolver: open resolved client failed", "err", err)

		return fmt.Errorf("open resolved client: %w", err)
	}

	defer func() { _ = resolvedClient.Close() }()

	failures := o.reconcileExistingLinks(ctx, resolvedClient, wanted)

	for connID, intent := range wanted {
		if !intent.Ready || len(intent.DNS)+len(intent.Domains) == 0 ||
			o.state.Links[connID] != nil {
			continue
		}

		info, found, err := o.links.LinkByIndex(intent.Index)
		if err != nil {
			failures = append(failures, failure("observe configured resolver link", err))

			continue
		}

		if !found {
			failures = append(
				failures,
				failure("observe configured resolver link", errLinkNotFound),
			)

			continue
		}

		if info.Name != intent.Name {
			failures = append(failures, fmt.Errorf("%w: %s", errConnLinkChanged, connID))

			continue
		}

		value := &record{
			Name:     intent.Name,
			Index:    intent.Index,
			Identity: info.Identity,
			DNS:      nil,
			Domains:  nil,
		}
		o.state.Links[connID] = value
		if err := o.applyRecord(ctx, resolvedClient, value, intent); err != nil {
			failures = append(failures, fmt.Errorf("connection %s: %w", connID, err))
		}
	}

	if err := o.save(); err != nil {
		failures = append(failures, err)
	}

	if err := errors.Join(failures...); err != nil {
		return err
	}

	return nil
}

func (o *Ownership) save() error {
	data, err := json.Marshal(o.state)
	if err != nil {
		return failure("encode resolver journal", err)
	}

	if _, err := o.store.WriteFile(o.path, append(data, '\n'), journalFileMode); err != nil {
		return failure("write resolver journal", err)
	}

	return nil
}

func (o *Ownership) verify(value *record) error {
	info, found, err := o.links.LinkByIndex(value.Index)
	if err != nil {
		return failure("observe resolver link", err)
	}

	if !found {
		return failure("observe resolver link", errLinkNotFound)
	}

	if info.Name != value.Name ||
		info.Index != value.Index ||
		info.Identity != value.Identity {
		slog.Warn(
			"resolver link identity changed",
			"interface",
			value.Name,
			"err",
			errLinkIdentityChanged,
		)

		return fmt.Errorf("%w: %s", errLinkIdentityChanged, value.Name)
	}

	return nil
}

func (o *Ownership) reconcileExistingLinks(
	ctx context.Context,
	resolvedClient ResolvedClient,
	wanted map[string]Intent,
) []error {
	var failures []error

	for connID, value := range o.state.Links {
		intent, configured := wanted[connID]
		if configured && !intent.Ready {
			continue
		}

		if configured &&
			(value.Index != intent.Index || value.Name != intent.Name) {
			intent.DNS = nil
			intent.Domains = nil
		}

		if err := o.applyRecord(ctx, resolvedClient, value, intent); err != nil {
			failures = append(failures, fmt.Errorf("connection %s: %w", connID, err))
		}

		if value.DNS == nil && value.Domains == nil {
			delete(o.state.Links, connID)
		}
	}

	return failures
}

func (o *Ownership) retireMissingLinks() error {
	modified := false

	for connID, value := range o.state.Links {
		info, found, err := o.links.LinkByIndex(value.Index)
		if !found && err == nil {
			delete(o.state.Links, connID)
			modified = true

			continue
		}

		if err != nil {
			return failure("observe journaled resolver link", err)
		}

		if info.Name != value.Name ||
			info.Index != value.Index ||
			info.Identity != value.Identity {
			delete(o.state.Links, connID)
			modified = true
		}
	}

	if modified {
		return o.save()
	}

	return nil
}

func (o *Ownership) applyRecord(
	ctx context.Context,
	resolvedClient ResolvedClient,
	value *record,
	intent Intent,
) error {
	dnsErr := reconcileField(
		o,
		value,
		&value.DNS,
		intent.DNS,
		func() ([]DNS, error) {
			return resolvedClient.DNS(ctx, value.Index)
		},
		func(values []DNS) error {
			return resolvedClient.SetDNS(ctx, value.Index, values)
		},
	)
	domainsErr := reconcileField(
		o,
		value,
		&value.Domains,
		intent.Domains,
		func() ([]Domain, error) {
			return resolvedClient.Domains(ctx, value.Index)
		},
		func(values []Domain) error {
			return resolvedClient.SetDomains(ctx, value.Index, values)
		},
	)
	if err := errors.Join(dnsErr, domainsErr); err != nil {
		return err
	}

	return nil
}

func hasSettings(intents []Intent) bool {
	for _, intent := range intents {
		if intent.Ready && len(intent.DNS)+len(intent.Domains) > 0 {
			return true
		}
	}

	return false
}

func equalValues[T resolverValue](left, right []T) bool {
	return len(left) == len(right) &&
		(len(left) == 0 || reflect.DeepEqual(left, right))
}

func reconcileField[T resolverValue](
	owner *Ownership,
	link *record,
	saved **field[T],
	wanted []T,
	read func() ([]T, error),
	write func([]T) error,
) error {
	if len(wanted) == 0 && *saved == nil {
		return nil
	}

	releasing := len(wanted) == 0
	current, err := read()
	if err != nil {
		return err
	}

	if len(wanted) == 0 {
		state := *saved
		owned := state.Verified != nil &&
			equalValues(current, *state.Verified) ||
			state.Pending != nil &&
				equalValues(current, *state.Pending)
		if !owned {
			*saved = nil
			if err := owner.save(); err != nil {
				return err
			}

			slog.Warn(
				"resolver external change preserved",
				"interface",
				link.Name,
				"err",
				errExternalChangePreserv,
			)

			return fmt.Errorf("%w: %s", errExternalChangePreserv, link.Name)
		}

		wanted = state.Original
	} else if *saved == nil {
		*saved = &field[T]{
			Original: current,
			Pending:  nil,
			Verified: nil,
		}
	}

	state := *saved
	if !equalValues(current, wanted) {
		if err := writeField(owner, link, state, wanted, read, write); err != nil {
			return err
		}
	}

	if releasing {
		*saved = nil
	} else {
		state.Verified = &wanted
		state.Pending = nil
	}

	return owner.save()
}

func writeField[T resolverValue](
	owner *Ownership,
	link *record,
	state *field[T],
	wanted []T,
	read func() ([]T, error),
	write func([]T) error,
) error {
	state.Pending = &wanted
	if err := owner.save(); err != nil {
		return err
	}

	if err := owner.verify(link); err != nil {
		return err
	}

	if err := write(wanted); err != nil {
		return err
	}

	observed, err := read()
	if err != nil {
		return err
	}

	if !equalValues(observed, wanted) {
		slog.Warn(
			"resolver readback differs from target",
			"interface",
			link.Name,
			"err",
			errReadbackDiffers,
		)

		return fmt.Errorf("%w: %s", errReadbackDiffers, link.Name)
	}

	return nil
}

func failure(operation string, err error) error {
	slog.Warn("resolver operation failed", "operation", operation, "result", "failed")

	return fmt.Errorf("%s: %w", operation, err)
}
