package resolved

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/internal/atomicfile"
	"goodkind.io/mwan/daemon/internal/netif"
)

// Intent supplies one configured connection and its current ready link.
type Intent struct {
	ConnectionID string
	Name         string
	Index        int
	Ready        bool
	DNS          []DNS
	Domains      []Domain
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

// Ownership journals each resolver field before changing resolved.
type Ownership struct {
	mu    sync.Mutex
	path  string
	state journal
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
)

// NewOwnership loads an absolute journal path without changing resolver
// settings.
//
// Daemon startup calls NewOwnership to recover prior per-link DNS and domain
// records from disk before reconciling systemd-resolved. It rejects relative
// paths, invalid JSON, and mismatched boot identities while starting an empty
// journal when path does not exist.
//
// Example:
//
//	Startup loads /run/mwan/resolved-journal.json to restore previously
//	recorded DNS servers for wan0 before applying new intent.
func NewOwnership(path string) (*Ownership, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: %q", errJournalPathRelative, path)
	}

	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, failure("read boot identity", err)
	}

	owner := &Ownership{
		mu:   sync.Mutex{},
		path: path,
		state: journal{
			Version: 1,
			BootID:  strings.TrimSpace(string(boot)),
			Links:   map[string]*record{},
		},
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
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
		if connID == "" || value == nil || value.Index <= 0 || value.Name == "" ||
			value.Identity == "" {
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

// Reconcile applies static DNS and domain intent to systemd-resolved and
// restores journaled original settings for fields no longer configured.
//
// Daemon startup and reload call Reconcile with the current link intents.
// Before modifying a link through D-Bus, Reconcile persists the prior value
// and pending target in the journal file so crash recovery preserves
// external changes and detects link identity replacement.
//
// Example:
//
//	When DNS server 192.0.2.53 is removed from network.json for enwan0,
//	Reconcile restores the original resolved DNSEx list if unchanged.
func (o *Ownership) Reconcile(ctx context.Context, intents []Intent) error {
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

	resolvedClient, err := openClient()
	if err != nil {
		return err
	}
	defer resolvedClient.connection.Close()
	var failures []error

	for connID, value := range o.state.Links {
		intent, configured := wanted[connID]
		if configured && !intent.Ready {
			continue
		}

		if configured && (value.Index != intent.Index || value.Name != intent.Name) {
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

	for connID, intent := range wanted {
		if !intent.Ready || len(intent.DNS)+len(intent.Domains) == 0 ||
			o.state.Links[connID] != nil {
			continue
		}

		link, err := netlink.LinkByIndex(intent.Index)
		if err != nil {
			failures = append(failures, failure("observe configured resolver link", err))

			continue
		}

		if link.Attrs().Name != intent.Name {
			failures = append(failures, fmt.Errorf("%w: %s", errConnLinkChanged, connID))

			continue
		}

		value := &record{
			Name:     intent.Name,
			Index:    intent.Index,
			Identity: netif.LinkOwnershipIdentity(link),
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

	if _, err := atomicfile.Write(o.path, append(data, '\n'), 0o600); err != nil {
		return failure("write resolver journal", err)
	}

	directory, err := os.Open(filepath.Dir(o.path))
	if err != nil {
		return failure("open resolver journal directory", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return failure("sync resolver journal directory", err)
	}

	return nil
}

func (o *Ownership) verify(value *record) error {
	link, err := netlink.LinkByIndex(value.Index)
	if err != nil {
		return failure("observe resolver link", err)
	}

	if link.Attrs().Name != value.Name ||
		!netif.LinkMatchesIdentity(link, value.Index, value.Identity) {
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

func (o *Ownership) retireMissingLinks() error {
	modified := false

	for connID, value := range o.state.Links {
		link, err := netlink.LinkByIndex(value.Index)
		if _, absent := errors.AsType[netlink.LinkNotFoundError](err); absent {
			delete(o.state.Links, connID)
			modified = true

			continue
		}

		if err != nil {
			return failure("observe journaled resolver link", err)
		}

		if link.Attrs().Name != value.Name ||
			!netif.LinkMatchesIdentity(link, value.Index, value.Identity) {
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
	resolvedClient *client,
	value *record,
	intent Intent,
) error {
	dnsErr := reconcileField(
		o,
		value,
		&value.DNS,
		intent.DNS,
		func() ([]DNS, error) { return resolvedClient.dns(ctx, value.Index) },
		func(values []DNS) error { return resolvedClient.setDNS(ctx, value.Index, values) },
	)
	domainsErr := reconcileField(
		o,
		value,
		&value.Domains,
		intent.Domains,
		func() ([]Domain, error) { return resolvedClient.domains(ctx, value.Index) },
		func(values []Domain) error { return resolvedClient.setDomains(ctx, value.Index, values) },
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
	return len(left) == len(right) && (len(left) == 0 || reflect.DeepEqual(left, right))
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
		owned := state.Verified != nil && equalValues(current, *state.Verified) ||
			state.Pending != nil && equalValues(current, *state.Pending)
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
		*saved = &field[T]{Original: current, Pending: nil, Verified: nil}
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
