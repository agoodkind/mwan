// Package resolver applies configured and acquired DNS to owned links.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/dnsresolver"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

const (
	moduleName          = "resolver"
	dnsFamilyIPv4 int32 = 2
	dnsFamilyIPv6 int32 = 10
)

var (
	errInvalidConfigType     = errors.New("resolver: invalid config type")
	errOwnedLinkResultsEmpty = errors.New("resolver: owned link results are required")
	errBackendRequired       = errors.New("resolver: backend is required")
)

// RDNSSOption stores one IPv6 Recursive DNS Server
// option parsed from a Router Advertisement.
type RDNSSOption struct {
	Lifetime time.Duration
	Servers  []netip.Addr
}

// RAClient receives IPv6 Router Advertisement RDNSS
// options for one link.
type RAClient interface {
	ReceiveRDNSS(
		ctx context.Context,
		timeout time.Duration,
		solicit bool,
	) ([]RDNSSOption, netip.Addr, error)
	Close() error
}

// Backend supplies host adapters for resolver
// ownership and Router Advertisement observation.
type Backend struct {
	DNSDeps      func() dnsresolver.Dependencies
	OpenRAClient func(
		ctx context.Context,
		log *slog.Logger,
		iface string,
	) (RAClient, error)
}

// Config supplies resolver intent and its durable journal path.
type Config struct {
	Connections []interfaceintent.Connection
	StateFile   string
}

// ModuleConfigName identifies the resolver module.
//
// Controller reads this key when matching Config entries in ModuleConfigs
// during daemon startup and reload.
//
// Example:
//
//	Input:  moduleconfig.Build stores resolver.Config in the module set
//	Output: returns "resolver" as the registry key
func (Config) ModuleConfigName() string { return moduleName }

// Module combines configured DNS with valid acquired DNS in one resolver
// journal.
type Module struct {
	controller.BaseModule

	mu            sync.Mutex
	backend       Backend
	clk           clock.Clock
	connections   []interfaceintent.Connection
	stateFile     string
	ownership     *dnsresolver.Ownership
	reconcileFunc func(context.Context, []dnsresolver.Intent) error
	ra            map[string]*raSession

	workerCancel  context.CancelFunc
	workerWake    chan struct{}
	workerDone    chan struct{}
	workerRunning bool
	workerLog     *slog.Logger
	generation    uint64
	pending       *resolverRequest
	active        *resolverRequest
	lastCompleted *resolverResult
}

// New validates resolver config and opens the
// DNS ownership journal before startup.
//
// Callstack: start > controller > [resolver]
//
// Called by:
//
//	Controller.New -> Lookup (loop.go)
//
// Calls:
//   - hasStaticSettings (resolver.go)
//   - resolved.NewOwnership (in resolved)
//
// What it does:
//  1. Returns an unconfigured module when config
//     is nil, or rejects unexpected types.
//  2. Opens resolved.Ownership when StateFile or
//     owned DNS settings are configured.
//
// Example:
//
//	With static DNS servers on enwan0 and a state
//	file, New loads resolver ownership for Init.
func New(
	config controller.ModuleConfig,
	backend Backend,
	clk clock.Clock,
) (*Module, error) {
	settings := Config{Connections: nil, StateFile: ""}
	if config != nil {
		var ok bool
		settings, ok = config.(Config)
		if !ok {
			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, config)
		}
	}

	if clk == nil {
		clk = clock.NewReal()
	}

	module := &Module{
		BaseModule:    controller.NewBaseModule(moduleName),
		mu:            sync.Mutex{},
		backend:       backend,
		clk:           clk,
		connections:   settings.Connections,
		stateFile:     settings.StateFile,
		ownership:     nil,
		reconcileFunc: nil,
		ra:            map[string]*raSession{},
		workerCancel:  nil,
		workerWake:    nil,
		workerDone:    nil,
		workerRunning: false,
		workerLog:     nil,
		generation:    0,
		pending:       nil,
		active:        nil,
		lastCompleted: nil,
	}
	if settings.StateFile == "" && !hasStaticSettings(settings.Connections) {
		return module, nil
	}

	if backend.DNSDeps == nil {
		return nil, errBackendRequired
	}

	ownership, err := dnsresolver.NewOwnership(settings.StateFile, backend.DNSDeps())
	if err != nil {
		slog.Warn("resolver: load ownership failed", "err", err)

		return nil, fmt.Errorf("resolver ownership: %w", err)
	}

	module.ownership = ownership

	return module, nil
}

// Reconfigure replaces owned DNS settings during
// a config reload.
//
// Callstack: reload > controller > [resolver]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//	(loop.go)
//
// Calls:
//   - validateOwnedLinks (resolver.go)
//
// What it does:
//  1. Rejects wrong config types or a changed
//     StateFile path that requires a restart.
//  2. Confirms Env.OwnedLinks is available for
//     enabled MWAN connections.
//  3. Stores the replacement connections under
//     lock for the next reconcile pass.
//
// Example:
//
//	Adding search domain example.internal on
//	enwan0 updates systemd-resolved next pass.
func (module *Module) Reconfigure(ctx context.Context, config controller.ModuleConfig) error {
	settings, ok := config.(Config)
	if !ok {
		module.Log.WarnContext(
			ctx,
			"invalid resolver settings",
			"err",
			controller.ErrReloadSettings,
		)

		return fmt.Errorf("%w: resolver received %T", controller.ErrReloadSettings, config)
	}

	if settings.StateFile != module.stateFile {
		module.Log.WarnContext(ctx, "resolver journal path requires restart")

		return fmt.Errorf(
			"%w: resolver journal path requires a restart",
			controller.ErrReloadSettings,
		)
	}

	if err := validateOwnedLinks(module.Env, settings.Connections); err != nil {
		return err
	}

	module.mu.Lock()
	defer module.mu.Unlock()
	module.connections = settings.Connections
	module.generation++
	module.lastCompleted = nil

	return nil
}

func hasStaticSettings(connections []interfaceintent.Connection) bool {
	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN ||
			connection.Enabled != nil && !*connection.Enabled {
			continue
		}

		intent := aggregate(connection)
		if len(intent.DNS)+len(intent.Domains) != 0 || wantsRADNS(connection) ||
			wantsDHCPDNS(connection) ||
			wantsDHCPv4DNS(connection) {
			return true
		}
	}

	return false
}

// Init binds controller.Env and verifies that
// owned link results exist on startup.
//
// Callstack: start > controller > [resolver]
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - validateOwnedLinks (resolver.go)
//
// What it does:
//  1. Returns ErrModuleDisabled when ownership
//     was not opened during New.
//  2. Rejects startup if Env.OwnedLinks is nil
//     while enabled MWAN links exist.
//
// Example:
//
//	When OwnedLinks is present, Init succeeds so
//	Reconcile can update systemd-resolved DNS.
func (module *Module) Init(ctx context.Context, env *controller.Env) error {
	module.InitBase(env, "module", moduleName)
	if module.ownership == nil {
		return controller.ErrModuleDisabled
	}

	if err := validateOwnedLinks(env, module.connections); err != nil {
		return err
	}

	module.mu.Lock()
	module.startWorkerLocked(ctx)
	module.mu.Unlock()

	return nil
}

// Shutdown cancels active RA sessions and waits for the background resolver
// worker goroutine to exit.
//
// Example:
//
//	On SIGTERM, Shutdown stops RA observers and drains in-flight D-Bus work.
func (module *Module) Shutdown(_ context.Context, _ *slog.Logger) error {
	module.mu.Lock()
	for id, session := range module.ra {
		if session.cancel != nil {
			session.cancel()
		}

		delete(module.ra, id)
	}

	module.mu.Unlock()

	module.stopWorker()

	return nil
}

func validateOwnedLinks(env *controller.Env, connections []interfaceintent.Connection) error {
	if env.OwnedLinks != nil {
		return nil
	}

	for _, connection := range connections {
		if connection.Owner == interfaceintent.OwnerMWAN &&
			(connection.Enabled == nil || *connection.Enabled) {
			return errOwnedLinkResultsEmpty
		}
	}

	return nil
}

// Reconcile merges static, DHCP, and RA DNS for
// owned links and updates systemd-resolved.
//
// Callstack: loop > reconcile > [resolver] > DBus
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//
// Calls:
//   - aggregate (resolver.go)
//   - OwnedLinks.Get (in controller)
//   - leaseDNS / dhcpv4DNS (resolver.go)
//   - routerDNS (ra.go)
//   - ownership.Reconcile (in resolved)
//
// What it does:
//  1. Combines static DNS and domains with valid
//     DHCPv6, DHCPv4, and RA servers per link.
//  2. Stops RA sessions for links that no longer
//     use router-advertisement DNS.
//  3. Writes the final intents via resolved.
//
// Example:
//
//	When enwan0 gets DNS 192.0.2.53 from DHCPv4,
//	Reconcile pushes that server to resolved.
func (module *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	module.mu.Lock()
	defer module.mu.Unlock()
	intents := make([]dnsresolver.Intent, 0, len(module.connections))
	activeRA := map[string]bool{}
	var reconcileErr error

	for _, connection := range module.connections {
		if connection.Owner != interfaceintent.OwnerMWAN ||
			connection.Enabled != nil && !*connection.Enabled {
			continue
		}

		intent := aggregate(connection)
		link, ok := module.Env.OwnedLinks.Get(connection.ID.String())
		if ok && link.Status == netstate.OwnedLinkReady &&
			link.IfIndex > 0 && link.ActualName != "" {
			intent.Ready = true
			intent.Index = link.IfIndex
			intent.Name = link.ActualName
			appendDNS(&intent, module.leaseDNS(connection, link.ActualName))
			appendDNS(&intent, module.dhcpv4DNS(connection, link))
			if wantsRADNS(connection) {
				id := connection.ID.String()
				activeRA[id] = true
				servers, err := module.routerDNS(ctx, id, link, log)
				reconcileErr = errors.Join(reconcileErr, err)
				appendDNS(&intent, servers)
			}
		}

		intents = append(intents, intent)
	}

	for id, session := range module.ra {
		if !activeRA[id] {
			session.cancel()
			delete(module.ra, id)
		}
	}

	intents = cloneIntents(intents)
	module.workerLog = log
	module.startWorkerLocked(ctx)

	if module.pending != nil && intentsEqual(module.pending.intents, intents) {
		return reconcileErr
	}

	if module.pending == nil && module.workerRunning && module.active != nil &&
		intentsEqual(module.active.intents, intents) {
		return reconcileErr
	}

	if module.pending == nil && !module.workerRunning && module.lastCompleted != nil &&
		module.lastCompleted.generation == module.generation &&
		intentsEqual(module.lastCompleted.intents, intents) &&
		module.lastCompleted.err != nil && !module.lastCompleted.consumed {
		module.lastCompleted.consumed = true
		log.WarnContext(
			ctx,
			"resolver application failed",
			"operation",
			"reconcile",
			"result",
			"failed",
		)

		return errors.Join(
			reconcileErr,
			fmt.Errorf("apply resolver configuration: %w", module.lastCompleted.err),
		)
	}

	module.generation++
	module.pending = &resolverRequest{
		generation: module.generation,
		intents:    intents,
	}
	module.wakeWorkerLocked()

	return reconcileErr
}

func (module *Module) leaseDNS(connection interfaceintent.Connection, name string) []netip.Addr {
	if !wantsDHCPDNS(connection) || module.Env.Delegations == nil {
		return nil
	}

	lease, found := module.Env.Delegations.Get(name)
	if !found || !lease.UseDNS {
		return nil
	}

	now := module.clk.Now()

	for _, prefix := range lease.Prefixes {
		if now.Before(prefix.ValidUntil) {
			return lease.DNS
		}
	}

	for _, address := range lease.Addresses {
		if now.Before(address.ValidUntil) {
			return lease.DNS
		}
	}

	return nil
}

func wantsRADNS(connection interfaceintent.Connection) bool {
	return connection.IPv6 != nil && (connection.IPv6.Enabled == nil || *connection.IPv6.Enabled) &&
		connection.IPv6.UseRADNS != nil &&
		*connection.IPv6.UseRADNS
}

func wantsDHCPDNS(connection interfaceintent.Connection) bool {
	return connection.IPv6 != nil && (connection.IPv6.Enabled == nil || *connection.IPv6.Enabled) &&
		connection.IPv6.DHCPv6 != nil &&
		connection.IPv6.DHCPv6.UseDNS != nil &&
		*connection.IPv6.DHCPv6.UseDNS
}

func wantsDHCPv4DNS(connection interfaceintent.Connection) bool {
	return connection.IPv4 != nil && (connection.IPv4.Enabled == nil || *connection.IPv4.Enabled) &&
		connection.IPv4.DHCP != nil && *connection.IPv4.DHCP && connection.IPv4.DHCPv4 != nil &&
		connection.IPv4.DHCPv4.UseDNS != nil && *connection.IPv4.DHCPv4.UseDNS
}

func (module *Module) dhcpv4DNS(
	connection interfaceintent.Connection,
	link netstate.OwnedLinkResult,
) []netip.Addr {
	if !wantsDHCPv4DNS(connection) || module.Env.LiveState == nil {
		return nil
	}

	state, found := module.Env.LiveState.Snapshot().Connections[connection.ID.String()]
	if !found || state.Owner != interfaceintent.OwnerMWAN ||
		state.IPv4.AssignmentValid != "valid" ||
		state.IfIndex != link.IfIndex ||
		state.ActualName != link.ActualName {
		return nil
	}

	now := module.clk.Now()
	var servers []netip.Addr

	for _, assignment := range state.IPv4.Assignments {
		if assignment.ConnectionID != connection.ID || assignment.Family != "ipv4" ||
			assignment.Kind != interfaceintent.AssignmentDHCPv4 || assignment.Source != "dhcpv4" ||
			assignment.Route != nil || !assignment.Valid || assignment.ValidUntil == nil || !now.Before(
			*assignment.ValidUntil,
		) {
			continue
		}

		servers = append(servers, assignment.DNS...)
	}

	return servers
}

func appendDNS(intent *dnsresolver.Intent, addresses []netip.Addr) {
	for _, address := range addresses {
		address = address.Unmap()
		present := false

		for _, server := range intent.DNS {
			if existing, ok := netip.AddrFromSlice(server.Address); ok && existing == address {
				present = true

				break
			}
		}

		if !present {
			family := dnsFamilyIPv6
			if address.Is4() {
				family = dnsFamilyIPv4
			}

			intent.DNS = append(
				intent.DNS,
				dnsresolver.DNS{
					Family:     family,
					Address:    address.AsSlice(),
					Port:       0,
					ServerName: "",
				},
			)
		}
	}
}

func aggregate(connection interfaceintent.Connection) dnsresolver.Intent {
	intent := dnsresolver.Intent{
		ConnectionID: connection.ID.String(),
		Name:         connection.Name,
		Index:        0,
		Ready:        false,
		DNS:          nil,
		Domains:      nil,
	}
	addresses := map[netip.Addr]bool{}
	domains := map[string]bool{}
	appendFamily := func(family interfaceintent.Family) {
		if family.Enabled != nil && !*family.Enabled {
			return
		}

		for _, address := range family.DNS {
			address = address.Unmap()
			if addresses[address] {
				continue
			}

			addresses[address] = true
			server := dnsresolver.DNS{
				Family:     dnsFamilyIPv6,
				Address:    address.AsSlice(),
				Port:       0,
				ServerName: "",
			}
			if address.Is4() {
				server.Family = dnsFamilyIPv4
			}

			intent.DNS = append(intent.DNS, server)
		}

		for _, domain := range family.SearchDomains {
			if domains[domain] {
				continue
			}

			domains[domain] = true
			intent.Domains = append(
				intent.Domains,
				dnsresolver.Domain{Name: domain, RoutingOnly: false},
			)
		}
	}
	if connection.IPv4 != nil {
		appendFamily(connection.IPv4.Family)
	}

	if connection.IPv6 != nil {
		appendFamily(connection.IPv6.Family)
	}

	return intent
}
