// Package steering assigns each new connection to a provider. It owns the nft
// table and chain that carry the balancing rules, computes the split from the
// active tier's healthy providers and their weights, and reprograms the chain
// on every reconcile.
//
// It reads routing and translation readiness before assigning marks.
// It never deletes a table or a chain, so
// the kernel keeps marking on the last programmed rules across a binary swap.
package steering

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

const (
	moduleName = "steering"

	// maxSlots bounds the sum of the configured weights. The sum becomes the
	// generator's modulus and the map's element count, so a runaway weight in
	// inventory would otherwise build a map with millions of entries inside one
	// netlink batch. A gateway with a handful of providers never approaches it.
	maxSlots = 1024
)

// Member is one provider as the balancer sees it: the shared identity, the mark
// that selects its routing table, the tier it sits in, and its share of that
// tier.
type Member struct {
	controller.WANRef

	SelectionEnabled *bool
	TranslationV6    *config.IPv6Translation
	Mark             uint32
	Tier             uint8
	Weight           int
}

// Config uses provider and network settings from the shared configuration.
type Config struct {
	InternalInterfaces []string
	InternalNetworksV4 []string
	HashMode           string
	Members            []Member
	FilterPolicies     []FilterPolicy
}

// ModuleConfigName returns the registry key for this module config block.
//
// Controller reads this key when matching Config entries in ModuleConfigs
// during daemon startup and reload.
//
// Example:
//
//	Input:  moduleconfig.Build stores steering.Config in the module set
//	Output: returns "steering" as the registry key
func (Config) ModuleConfigName() string { return moduleName }

// Module owns the inet steering table and its prerouting chain.
type Module struct {
	controller.BaseModule

	backend      Backend
	cfg          Config
	stopMonitors context.CancelFunc

	// Parsed once at Init from cfg.
	internalNetworksV4 []netip.Prefix
	mode               HashMode

	// Injectable seams (real implementations wired at Init when nil).
	apply              func(context.Context, *slog.Logger, []Rule) error
	readInternalRoutes func(context.Context, *slog.Logger, string) (
		map[netip.Prefix]netstate.CurrentRoute,
		error,
	)
}

// New builds the steering module from its typed
// Config entry.
//
// Callstack: start > controller > [steering]
//
// Called by:
//
//	Controller.New -> Lookup (loop.go)
//
// Calls:
//   - newConfiguredModule (steering.go)
//
// What it does:
//  1. Uses empty settings when cfg is nil, or
//     validates a typed Config value.
//
// Example:
//
//	With Config for internal interface lan0 and
//	providers, New returns a steering Module.
func New(cfg controller.ModuleConfig, backend Backend) (*Module, error) {
	if backend == nil {
		return nil, errBackendRequired
	}

	steerCfg := Config{
		InternalInterfaces: nil,
		InternalNetworksV4: nil,
		HashMode:           "",
		Members:            nil,
		FilterPolicies:     nil,
	}

	if cfg != nil {
		typedConfig, ok := cfg.(Config)
		if !ok {
			slog.Warn("steering: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}

		steerCfg = typedConfig
	}

	return newConfiguredModule(steerCfg, backend), nil
}

// Reconfigure validates replacement steering
// settings and updates internal link monitors.
//
// Callstack: reload > controller > [steering]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//	(loop.go)
//
// Calls:
//   - parse (steering.go)
//   - startMonitors (steering.go)
//
// What it does:
//  1. Rejects wrong config types and validates
//     networks, hash mode, and member weights.
//  2. Restores prior settings if parsing fails.
//  3. Restarts internal interface monitors when
//     InternalInterfaces changed.
//
// Example:
//
//	Replacing internal interface lan0 with lan1
//	updates steering settings and restarts
//	monitors.
func (m *Module) Reconfigure(ctx context.Context, settings controller.ModuleConfig) error {
	cfg, ok := settings.(Config)
	if !ok {
		m.Log.ErrorContext(
			ctx,
			"invalid module settings",
			"err",
			controller.ErrReloadSettings,
			"type",
			fmt.Sprintf("%T", settings),
		)

		return fmt.Errorf("%w: steering received %T", controller.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()

	previous := m.cfg.InternalInterfaces
	old := m.cfg

	m.cfg = cfg
	if err := m.parse(); err != nil {
		m.cfg = old

		return err
	}

	if !slices.Equal(previous, cfg.InternalInterfaces) {
		m.stopMonitors()
		m.startMonitors(ctx)
	}

	return nil
}

// Init validates steering settings and starts
// internal link and nftables monitors on startup.
//
// Callstack: start > controller > [steering] > nft
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - parse (steering.go)
//   - newNFTApplier (applier.go)
//   - startMonitors (steering.go)
//   - controller.WatchNFTChanges (nftwatch.go)
//
// What it does:
//  1. Returns ErrModuleDisabled when provider
//     members are empty.
//  2. Validates networks, hash mode, and weights
//     and wires default nftables and netif seams.
//  3. Starts internal link monitors and watches
//     the inet steering table for changes.
//
// Example:
//
//	If lan0 flaps or the steering chain is wiped,
//	the monitors wake Reconcile to rebuild marks.
func (m *Module) Init(ctx context.Context, env *controller.Env) error {
	log := m.InitBase(env, "module", moduleName)
	log.InfoContext(
		ctx,
		"steering: Init",
		"member_count",
		len(m.cfg.Members),
		"hash_mode",
		m.cfg.HashMode,
	)

	if len(m.cfg.Members) == 0 {
		log.WarnContext(ctx, "steering: no providers configured; disabling module")

		return fmt.Errorf("%w: steering: no providers", controller.ErrModuleDisabled)
	}

	if err := m.parse(); err != nil {
		log.WarnContext(ctx, "steering: config parse failed", "err", err)

		return err
	}

	if m.apply == nil {
		m.apply = m.backend.ApplyRules
	}

	if m.readInternalRoutes == nil {
		m.readInternalRoutes = m.backend.ListInternalIPv6Routes
	}

	// The rules match on the internal link by name, so a link that comes back
	// with a new index needs the chain rewritten. The provider links are not
	// watched: a provider going away is a health verdict, which the health
	// module owns and which already drives a reconcile.
	m.startMonitors(ctx)

	if m.Env != nil && m.Env.NftWatcher != nil {
		// The recover keeps a monitor panic from taking down the daemon.
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					log.ErrorContext(
						ctx,
						"steering: nft-watch panicked",
						"err",
						fmt.Sprint(recovered),
					)
				}
			}()
			m.Env.NftWatcher.Watch(
				ctx,
				log,
				controller.NFTWatchRequest{
					Name:       moduleName,
					MatchTable: isSteerTable,
					RetryDelay: 0,
					OnMatch: func(event controller.NFTDeleteEvent) {
						log.InfoContext(
							ctx,
							"steering: table change detected; requesting reconcile",
							"table",
							event.TableName,
							"chain",
							event.ChainName,
						)
						if m.Env != nil && m.Env.RequestReconcile != nil {
							m.Env.RequestReconcile("steering: table change")
						}
					},
				},
			)
		}()
	}

	return nil
}

// isSteerTable reports whether table is the inet table this module owns.
func isSteerTable(name string, family uint8) bool {
	return family == nftFamilyINet && name == TableName
}

var (
	errIPv4Network          = errors.New("internal-network-v4 requires an IPv4 prefix")
	errInternalInterface    = errors.New("steering: internal-interface is required")
	errInvalidHashMode      = errors.New("steering: invalid hash_mode")
	errMemberIDRequired     = errors.New("steering: member connection ID is required")
	errMemberIfaceRequired  = errors.New("steering: member iface is required")
	errDuplicateMemberID    = errors.New("steering: duplicate member connection ID")
	errMemberMarkPositive   = errors.New("steering: member mark must be > 0")
	errMemberWeightPositive = errors.New("steering: member weight must be >= 1")
	errWeightSumExceedsMax  = errors.New("steering: member weights exceed maximum balancer slots")
	errInvalidConfigType    = errors.New("steering: invalid config type")
)

// Reconcile reprograms the inet steering chain
// from current health and routing readiness.
//
// Callstack: loop > reconcile > [steering] > nft
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//	Module.onMonitorEvent (steering.go)
//
// Calls:
//   - readHealth (in netif)
//   - readInternalRoutes (in netif)
//   - desiredRules (steering.go)
//   - apply.Apply (applier.go)
//
// What it does:
//  1. Reads WAN health verdicts and internal
//     IPv6 routes for every internal interface.
//  2. Builds weighted balancer marks from ready,
//     healthy providers in the active tier.
//  3. Applies the new nftables rules even when
//     zero providers are healthy so stale marks
//     are cleared.
//
// Example:
//
//	When ISP-A becomes unhealthy while ISP-B is
//	healthy, Reconcile steers new flows to ISP-B.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare steering forwarding change: %w", err)
	}

	log = log.With("op", "reconcile")

	internalRoutes := make(map[netip.Prefix]netstate.CurrentRoute)
	var ipv6RouteErrors error

	for _, iface := range m.cfg.InternalInterfaces {
		routes, err := m.readInternalRoutes(ctx, log, iface)
		if err != nil {
			readErr := fmt.Errorf("read internal IPv6 routes on %s: %w", iface, err)
			ipv6RouteErrors = errors.Join(ipv6RouteErrors, readErr)

			continue
		}

		maps.Copy(internalRoutes, routes)
	}

	desired := m.desiredRules(internalRoutes)
	if applyErr := m.apply(ctx, log, desired); applyErr != nil {
		log.WarnContext(ctx, "steering: apply failed", "err", applyErr)

		return fmt.Errorf("apply: %w", applyErr)
	}

	if ipv6RouteErrors != nil {
		return fmt.Errorf(
			"update IPv6 steering: %w",
			controller.IPv6ForwardingFailure(ipv6RouteErrors),
		)
	}

	return nil
}

func (m *Module) parse() error {
	if err := validateConfig(m.cfg); err != nil {
		return err
	}

	networks := make([]netip.Prefix, 0, len(m.cfg.InternalNetworksV4))
	for _, value := range m.cfg.InternalNetworksV4 {
		network, err := netip.ParsePrefix(value)
		if err != nil {
			slog.Warn("invalid steering IPv4 network", "value", value, "err", err)

			return fmt.Errorf("parse internal-network-v4 %q: %w", value, err)
		}

		if !network.Addr().Is4() {
			return fmt.Errorf("%w: %s", errIPv4Network, value)
		}

		networks = append(networks, network.Masked())
	}

	m.internalNetworksV4 = networks
	m.mode = HashMode(m.cfg.HashMode)

	return nil
}

// validateConfig rejects a configuration the module cannot program. The
// set-wide routing-number checks run at load time in networkjson; what is left
// here is what this module alone needs.
func validateConfig(cfg Config) error {
	if len(cfg.InternalInterfaces) == 0 {
		slog.Warn("steering: missing internal-interface")

		return errInternalInterface
	}

	switch HashMode(cfg.HashMode) {
	case HashModeRandom, HashModeSource, HashModeSourceDestination:
	default:
		slog.Warn("steering: unknown hash mode", "value", cfg.HashMode)

		return fmt.Errorf(
			"%w: %q is not one of random, source, source-destination",
			errInvalidHashMode,
			cfg.HashMode,
		)
	}

	seenIDs := make(map[string]bool, len(cfg.Members))
	weightSum := 0

	for idx, member := range cfg.Members {
		if member.Key() == "" {
			return fmt.Errorf("%w: member[%d]", errMemberIDRequired, idx)
		}

		if member.Iface == "" {
			return fmt.Errorf("%w: member[%d] (%s)", errMemberIfaceRequired, idx, member.Key())
		}

		if seenIDs[member.Key()] {
			return fmt.Errorf("%w: member[%d] %q", errDuplicateMemberID, idx, member.Key())
		}

		seenIDs[member.Key()] = true
		if member.Mark == 0 {
			return fmt.Errorf("%w: member[%d] (%s)", errMemberMarkPositive, idx, member.Key())
		}

		if member.Weight < 1 {
			return fmt.Errorf("%w: member[%d] (%s)", errMemberWeightPositive, idx, member.Key())
		}

		weightSum += member.Weight
	}

	if weightSum > maxSlots {
		return fmt.Errorf("%w: sum %d exceeds %d", errWeightSumExceedsMax, weightSum, maxSlots)
	}

	return validateFilterPolicies(cfg.FilterPolicies)
}

// desiredRules selects each family's active tier from the routing module's
// ready providers.
func (m *Module) desiredRules(
	internalRoutes map[netip.Prefix]netstate.CurrentRoute,
) []Rule {
	if m.Env == nil || m.Env.LiveState == nil {
		return nil
	}

	snapshot := m.Env.LiveState.Snapshot()

	return m.rulesForSnapshot(snapshot, internalRoutes)
}

func (m *Module) rulesForSnapshot(
	snapshot wanstate.Snapshot,
	internalRoutes map[netip.Prefix]netstate.CurrentRoute,
) []Rule {
	health := healthStatesFromLive(snapshot.Health)
	membersV4 := make([]Member, 0, len(m.cfg.Members))
	membersV6 := make([]Member, 0, len(m.cfg.Members))
	eligibleV4 := make(map[uint32]bool, len(m.cfg.Members))

	eligibleV6 := make(map[uint32]bool, len(m.cfg.Members))
	for _, member := range m.cfg.Members {
		selectionEnabled := config.ConnectionSelectionEnabled(member.SelectionEnabled)
		routing := snapshot.Routing[member.Key()]

		translation := snapshot.Translation[member.Key()]
		if routing.V4Ready && translation.V4.Ready &&
			netstate.HealthIsHealthy(health.State(member.Key())) {
			eligibleV4[member.Mark] = true
			if selectionEnabled {
				membersV4 = append(membersV4, member)
			}
		}

		if routing.V6Ready && translation.V6.Ready &&
			netstate.HealthIsHealthy(health.State(member.Key())) {
			eligibleV6[member.Mark] = true
			if selectionEnabled {
				membersV6 = append(membersV6, member)
			}
		}
	}

	assignV4 := balancerFor(membersV4, health)
	assignV6 := balancerFor(membersV6, health)

	return buildRules(ruleInput{
		InternalInterfaces: m.cfg.InternalInterfaces,
		InternalNetworksV4: m.internalNetworksV4,
		InternalRoutesV6:   internalRoutes,
		Mode:               m.mode,
		AssignV4:           assignV4,
		AssignV6:           assignV6,
		Members:            m.cfg.Members,
		EligibleV4:         eligibleV4,
		EligibleV6:         eligibleV6,
		FilterPolicies:     m.cfg.FilterPolicies,
		LearnedRoutes:      snapshot.LearnedRoutes,
	})
}

// onMonitorEvent reconciles steering when an
// internal link or main IPv6 route changes.
//
// Callstack: kernel > monitors > [steering] > nft
//
// Called by:
//
//	Env.StartModuleMonitors (monitors.go)
//
// Calls:
//   - Module.Reconcile (steering.go)
//   - Env.RequestReconcile (loop.go)
//
// What it does:
//  1. Ignores events other than internal link
//     state changes or main IPv6 route changes.
//  2. Runs Module.Reconcile and queues a retry
//     on the controller loop if reconcile fails.
func (m *Module) onMonitorEvent(ctx context.Context, log *slog.Logger, event netstate.Event) {
	linkChanged := event.Kind == netstate.EvLinkUp || event.Kind == netstate.EvLinkDown ||
		event.Kind == netstate.EvResync
	routeChanged := event.Family == "inet6" && event.TableID == rtTableMain &&
		(event.Kind == netstate.EvRouteAdded || event.Kind == netstate.EvRouteDeleted)
	if !linkChanged && !routeChanged {
		return
	}

	eventLog := log.With("kind", event.Kind.String(), "iface", event.Iface)
	eventLog.DebugContext(ctx, "steering: internal link event, reconciling")
	if err := m.Reconcile(ctx, eventLog); err != nil {
		if m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("steering: internal network update failed")
		}

		eventLog.WarnContext(
			ctx,
			"steering: reconcile after internal network change failed",
			"err",
			err,
		)
	}
}

func healthStatesFromLive(members map[string]wanstate.MemberHealth) netstate.HealthStates {
	states := make(netstate.HealthStates, len(members))
	for key, member := range members {
		if member.Verdict != "" {
			states[key] = string(member.Verdict)
		}
	}

	return states
}

func newConfiguredModule(configuration Config, backend Backend) *Module {
	return &Module{
		BaseModule:         controller.NewBaseModule(moduleName),
		backend:            backend,
		cfg:                configuration,
		internalNetworksV4: nil,
		stopMonitors:       nil,
		mode:               "",
		apply:              nil,
		readInternalRoutes: nil,
	}
}

func (m *Module) startMonitors(ctx context.Context) {
	monitorCtx, cancel := context.WithCancel(ctx)
	m.stopMonitors = cancel
	m.Env.StartModuleMonitors(
		monitorCtx,
		m.Log,
		moduleName,
		m.cfg.InternalInterfaces,
		m.Env.ConfiguredConnections(),
		m.onMonitorEvent,
	)
}
