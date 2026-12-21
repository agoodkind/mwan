// Package resolver applies configured and acquired DNS to owned links.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/clock"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/resolved"
)

const (
	moduleName          = "resolver"
	dnsFamilyIPv4 int32 = 2
	dnsFamilyIPv6 int32 = 10
)

var (
	errInvalidConfigType     = errors.New("resolver: invalid config type")
	errOwnedLinkResultsEmpty = errors.New("resolver: owned link results are required")
)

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

	mu          sync.Mutex
	connections []interfaceintent.Connection
	stateFile   string
	ownership   *resolved.Ownership
	ra          map[string]*raSession
	clock       clock.Clock
}

// New loads the resolver journal before the module starts.
//
// Passing nil returns an unconfigured module; passing any other type returns
// errInvalidConfigType. Non-empty StateFile or static DNS settings open the
// resolved.Ownership journal before Init runs.
//
// Example:
//
//	Input:  Config with static DNS servers on enatt0 and a journal path
//	Output: Module ready for Init with loaded resolver ownership state
func New(config controller.ModuleConfig) (*Module, error) {
	settings := Config{Connections: nil, StateFile: ""}
	if config != nil {
		var ok bool
		settings, ok = config.(Config)
		if !ok {
			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, config)
		}
	}

	module := &Module{
		BaseModule:  controller.NewBaseModule(moduleName),
		mu:          sync.Mutex{},
		connections: settings.Connections,
		stateFile:   settings.StateFile,
		ownership:   nil,
		ra:          map[string]*raSession{},
		clock:       clock.Real{},
	}
	if settings.StateFile == "" && !hasStaticSettings(settings.Connections) {
		return module, nil
	}

	ownership, err := resolved.NewOwnership(settings.StateFile)
	if err != nil {
		slog.Warn("resolver: load ownership failed", "err", err)

		return nil, fmt.Errorf("resolver ownership: %w", err)
	}

	module.ownership = ownership

	return module, nil
}

// Reconfigure replaces DNS intent for future reconciliation passes.
//
// Changing StateFile requires a restart and returns ErrReloadSettings.
// Reconciliation retires observers for removed WANs and starts new ones.
//
// Example:
//
//	Input:  reloaded Config adding search domain example.internal on enatt0
//	Output: next Reconcile updates systemd-resolved for enatt0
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

// Init binds controller.Env during Controller.Run startup and verifies that
// Env.OwnedLinks is available for enabled MWAN connections.
//
// When New left the ownership journal nil because StateFile and static DNS
// settings were omitted, Init returns controller.ErrModuleDisabled.
// Otherwise it rejects a nil Env.OwnedLinks when any enabled MWAN connection
// exists.
//
// Example:
//
//	OwnedLinks present: Init succeeds and Reconcile updates resolved DNS
//	OwnedLinks nil:     Init fails startup before writing resolver state
func (module *Module) Init(_ context.Context, env *controller.Env) error {
	module.InitBase(env, "module", moduleName)
	if module.ownership == nil {
		return controller.ErrModuleDisabled
	}

	return validateOwnedLinks(env, module.connections)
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

// Reconcile applies current resolver contributions to systemd-resolved and
// restores removed fields.
//
// It iterates every enabled MWAN-owned connection under the module lock and
// collects active Router Advertisement DNS entries before writing state.
//
// Example:
//
//	Input:  enatt0 gains DNS server 192.0.2.53 during DHCPv4 renewal
//	Output: systemd-resolved updates DNS servers for enatt0
func (module *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	module.mu.Lock()
	defer module.mu.Unlock()
	intents := make([]resolved.Intent, 0, len(module.connections))
	activeRA := map[string]bool{}
	var reconcileErr error

	for _, connection := range module.connections {
		if connection.Owner != interfaceintent.OwnerMWAN ||
			connection.Enabled != nil && !*connection.Enabled {
			continue
		}

		intent := aggregate(connection)
		link, ok := module.Env.OwnedLinks.Get(connection.ID.String())
		if ok && link.Status == netif.OwnedLinkReady && link.IfIndex > 0 && link.ActualName != "" {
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

	if err := module.ownership.Reconcile(ctx, intents); err != nil {
		log.WarnContext(
			ctx,
			"resolver application failed",
			"operation",
			"reconcile",
			"result",
			"failed",
		)

		return errors.Join(reconcileErr, fmt.Errorf("apply resolver configuration: %w", err))
	}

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

	now := module.clock.Now()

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
	link netif.OwnedLinkResult,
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

	now := module.clock.Now()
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

func appendDNS(intent *resolved.Intent, addresses []netip.Addr) {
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
				resolved.DNS{Family: family, Address: address.AsSlice(), Port: 0, ServerName: ""},
			)
		}
	}
}

func aggregate(connection interfaceintent.Connection) resolved.Intent {
	intent := resolved.Intent{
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
			server := resolved.DNS{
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
				resolved.Domain{Name: domain, RoutingOnly: false},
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

func init() {
	controller.Register(
		moduleName,
		func(config controller.ModuleConfig) (controller.Module, error) {
			return New(config)
		},
	)
}
