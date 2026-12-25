// Package wanroutes ports the MWAN update-routes policy-routing inventory into
// a controller module.
package wanroutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	moduleName = "wan.routes"
	familyV4   = "inet"
	familyV6   = "inet6"

	// catchAllPriority is the rule pair that sends everything arriving on the
	// internal link to one provider's table. It sits above every mark rule, so
	// it is consulted only after those miss.
	catchAllPriority = 50

	// hostPrefixBitsV4 is the prefix length of a single IPv4 address.
	hostPrefixBitsV4 = 32
)

// Config is the parsed [daemon.modules.wan.routes] runtime config.
type Config struct {
	InternalInterfaces []string
	InternalNetworksV4 []string
	HealthStateFile    string
	WANs               []WAN
}

// ModuleConfigName returns the registry key for this module config block.
//
// Controller reads this key when matching Config entries in ModuleConfigs
// during daemon startup and reload.
//
// Example:
//
//	Input:  moduleconfig.Build stores wanroutes.Config in the module set
//	Output: returns "wan.routes" as the registry key
func (Config) ModuleConfigName() string { return moduleName }

// WAN is one configured uplink and its owned policy-routing slots. The
// embedded controller.WANRef holds the shared per-WAN identity (Name, Iface);
// the remaining fields are the wan.routes-specific per-WAN routing and
// steering data.
type WAN struct {
	controller.WANRef

	SelectionEnabled *bool
	Owned            bool
	TableID          int
	FwMark           uint32
	FwMarkPrio       int
	FromPrio         int
	TranslationV4    *config.IPv4Translation
	TranslationV6    *config.IPv6Translation
	// V4Source is the WAN's static IPv4 link address. When set, traffic the box
	// sources from that address is pinned to this WAN's table via a v4 source
	// rule at FromPrio, the IPv4 twin of the translated-prefix v6 source rule. Only
	// static-link WANs set it; a WAN on a dynamic link leaves it empty and gets
	// no v4 source rule.
	V4Source string
	// Tier is the preference tier this provider sits in, from configuration.
	// The lowest-numbered tier holding a healthy provider carries new
	// connections.
	Tier uint8
	// Weight is this provider's share of its tier. wan.routes does not spread
	// traffic itself, so it carries the value only to hand it to the management
	// surface, which publishes what the daemon loaded.
	Weight int
	// MappedExternals are the external addresses of this provider's static
	// mappings. One inside a subnet this link is connected to is held on the
	// link as a host address, because the upstream gateway resolves it on the
	// link; one outside every connected subnet is routed here and needs
	// nothing.
	MappedExternals      []netip.Addr
	LocalMappedExternals []netip.Addr
	Tunnel               *interfaceintent.Tunnel
	BGPRouteMetrics      []int
}

type gatewaySet struct {
	V4                    string
	V6                    string
	V6Routed              bool
	internalV4Unavailable bool
}

type gateways map[string]gatewaySet

type ruleSlot struct {
	family   string
	priority int
}

// Module owns the WAN policy-routing rules and routes.
type Module struct {
	controller.BaseModule

	cfg          Config
	stopMonitors context.CancelFunc

	// The mutex protects the verified mapping snapshot published by addresses.
	ownedAddresses map[string][]netip.Addr

	// The mutex protects the last pass's tunnel results indexed by connection ID.
	endpointRoutes map[string]netif.RouteSpec
	endpointWatch  map[string]netif.RouteSpec
	tunnelReasons  map[string]string
	probeReasons   map[string]familyProbeReasons
}

// New builds the wan.routes module from its
// typed Config entry.
//
// Callstack: start > controller > [wan.routes]
//
// Called by:
//
//	Controller.New -> Lookup (loop.go)
//
// Calls:
//   - controller.NewBaseModule (in controller)
//   - Config.withDefaults (wanroutes.go)
//
// What it does:
//  1. Uses default empty settings when cfg is
//     nil, or validates a typed Config value.
//  2. Fills the default HealthStateFile path
//     when WANs are configured.
//
// Example:
//
//	With Config for WAN enwan0 and internal lan0,
//	New returns a wanroutes Module for Init.
func New(cfg controller.ModuleConfig) (*Module, error) {
	routeCfg := Config{
		InternalInterfaces: nil,
		InternalNetworksV4: nil,
		HealthStateFile:    "",
		WANs:               nil,
	}

	if cfg != nil {
		typedConfig, ok := cfg.(Config)
		if !ok {
			slog.Warn("wanroutes: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}

		routeCfg = typedConfig
	}

	return &Module{
		stopMonitors:   nil,
		BaseModule:     controller.NewBaseModule(moduleName),
		cfg:            routeCfg.withDefaults(),
		ownedAddresses: nil,
		endpointRoutes: nil,
		endpointWatch:  nil,
		tunnelReasons:  nil,
		probeReasons:   nil,
	}, nil
}

// gatewayDiscovery is one pass's gateway read. A provider whose link does not
// exist holds empty gateways, and missingLinks joins one error per family
// read that found no link.
type gatewayDiscovery struct {
	gateways     gateways
	missingLinks error
}

// Reconfigure validates new routing settings and
// restarts link monitors when interfaces change.
//
// Callstack: reload > controller > [wan.routes]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//	(loop.go)
//
// Calls:
//   - watchedIfaces (wanroutes.go)
//   - validateConfig (wanroutes.go)
//   - startMonitors (wanroutes.go)
//
// What it does:
//  1. Rejects wrong config types or invalid WAN,
//     slot, or tunnel settings before changing
//     active state.
//  2. Replaces m.cfg with defaults applied.
//  3. Restarts interface monitors if watched
//     interfaces changed.
//
// Example:
//
//	A valid reload replacing enwan0 with enwan1
//	stops the old monitor and starts a new one.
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

		return fmt.Errorf("%w: wanroutes received %T", controller.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()
	previous := watchedIfaces(m.cfg)
	if err := validateConfig(cfg); err != nil {
		return err
	}

	m.cfg = cfg.withDefaults()
	if !slices.Equal(previous, watchedIfaces(cfg)) {
		m.stopMonitors()
		m.startMonitors(ctx)
	}

	return nil
}

// Init validates routing config and starts
// policy-rule and link monitors on startup.
//
// Callstack: start > controller > [wan.routes]
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - validateConfig (wanroutes.go)
//   - netif.StartRuleMonitor (in netif)
//   - startMonitors (wanroutes.go)
//
// What it does:
//  1. Returns ErrModuleDisabled when WANs are
//     not configured.
//  2. Validates WAN settings and confirms tunnel
//     providers have Env.TunnelEndpointRoutes.
//  3. Starts the kernel policy-rule monitor and
//     interface monitors.
//
// Example:
//
//	On startup with enwan0 and a tunnel journal,
//	Init starts rule and link monitors.
func (m *Module) Init(ctx context.Context, env *controller.Env) error {
	log := m.InitBase(env, "module", moduleName)
	log.InfoContext(
		ctx,
		"wan.routes: Init",
		"wan_count",
		len(m.cfg.WANs),
		"health_state_file",
		m.cfg.HealthStateFile,
	)

	if len(m.cfg.WANs) == 0 {
		log.WarnContext(ctx, "wan.routes: missing WAN config; disabling module")

		return fmt.Errorf(
			"%w: wan.routes: no [daemon.modules.wan.routes] section",
			controller.ErrModuleDisabled,
		)
	}

	if err := validateConfig(m.cfg); err != nil {
		log.WarnContext(ctx, "wan.routes: validateConfig failed", "err", err)

		return err
	}

	for _, wan := range m.cfg.WANs {
		if wan.Tunnel != nil && env.TunnelEndpointRoutes == nil {
			log.WarnContext(
				ctx,
				"wan.routes: tunnel provider has no endpoint route journal",
				"connection_id",
				wan.Key(),
			)

			return fmt.Errorf("%w: %s", errTunnelRequiresAddressStateFile, wan.Key())
		}
	}

	if err := netif.StartRuleMonitor(
		ctx,
		log,
		func(event netif.RuleEvent) {
			m.onRuleEvent(ctx, log, event)
		},
	); err != nil {
		return fmt.Errorf("start policy-rule monitor: %w", err)
	}

	m.startMonitors(ctx)

	return nil
}

// Reconcile updates policy routes, rules,
// fallbacks, and live routing readiness.
//
// Callstack: loop > reconcile > [wan.routes] > netif
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//	Module.onMonitorEvent (wanroutes.go)
//
// Calls:
//   - ownMappedAddressesLocked
//     (mapped_addresses.go)
//   - discoverGateways (wanroutes.go)
//   - netif.ReadHealthState (in netif)
//   - reconcileEndpointRoutes (underlay_routes.go)
//   - reconcilePolicyRoutes (wanroutes.go)
//   - netif.ReconcileRules (in netif)
//   - reconcileFallbackRules (policy.go)
//   - removeDisabledRuleSlots (policy.go)
//   - publishLiveState (policy.go)
//
// What it does:
//  1. Discovers provider gateways and excludes
//     unready or failed address families.
//  2. Reconciles tunnel endpoint routes, table
//     routes, and non-fallback policy rules.
//  3. Installs catch-all fallback rules, prunes
//     disabled slots, and publishes LiveState.
//
// Example:
//
//	When ISP-A changes gateway on enwan0,
//	Reconcile updates its table route and rules.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare WAN routing change: %w", err)
	}

	log = log.With("op", "reconcile")
	log.DebugContext(ctx, "wan.routes: Reconcile entry")

	m.ownMappedAddressesLocked()

	// A missing link does not end the pass, because the other providers must
	// keep their rules while one card is detached. Any other gateway read
	// error ends it, because a transient netlink failure must not strip a
	// healthy provider.
	discovery, err := m.discoverGateways(ctx, log)
	if err != nil {
		log.WarnContext(ctx, "wan.routes: discoverGateways failed", "err", err)

		return errors.Join(discovery.missingLinks, err)
	}

	currentGateways := discovery.gateways
	m.excludeUnreadyOwnedFamilies(currentGateways)
	m.probeReasons = probeExclusions(m.cfg.WANs, m.familyHealth())
	currentGateways = withoutExcludedFamilies(currentGateways, m.probeReasons)
	health, err := netif.ReadHealthState(m.cfg.HealthStateFile)
	if err != nil {
		log.WarnContext(ctx, "wan.routes: ReadHealthState failed", "err", err)

		return errors.Join(
			discovery.missingLinks,
			fmt.Errorf("read health state %q: %w", m.cfg.HealthStateFile, err),
		)
	}

	translations := m.translationState()
	endpointErr := m.reconcileEndpointRoutes(ctx, log, currentGateways)
	reconcileErr := errors.Join(
		discovery.missingLinks,
		endpointErr,
		m.reconcilePolicyRoutes(ctx, log, currentGateways, health, translations),
	)

	rules, _ := m.desiredStateForPass(currentGateways, health, translations)
	for _, rule := range rules {
		if rule.Priority == catchAllPriority {
			continue
		}

		if err := netif.ReconcileRules(ctx, log, []netif.DesiredRule{rule}); err != nil {
			m.excludeRouteFamily(currentGateways, rule.TableID, rule.Family)
			reconcileErr = errors.Join(reconcileErr, fmt.Errorf("reconcile rule: %w", err))
		}
	}

	// Select fallback rules only after provider routes and rules have succeeded.
	rules, _ = m.desiredStateForPass(currentGateways, health, translations)
	reconcileErr = errors.Join(
		reconcileErr,
		m.reconcileFallbackRules(ctx, log, rules, currentGateways),
	)

	rules, _ = m.desiredStateForPass(currentGateways, health, translations)
	if err := removeDisabledRuleSlots(ctx, log, m.cfg, rules); err != nil {
		// A stale policy rule can override any provider selected by steering.
		clear(currentGateways)
		reconcileErr = errors.Join(reconcileErr, err)
	}

	m.publishLiveState(currentGateways, health, translations)

	return reconcileErr
}

// reconcilePolicyRoutes applies per-provider
// table defaults, BGP tables, and LAN routes.
//
// Callstack: reconcile > wan.routes > [routes]
//
// Called by:
//
//	Module.Reconcile (wanroutes.go)
//
// Calls:
//   - desiredStateForPass (wanroutes.go)
//   - reconcileTableDefault (wanroutes.go)
//   - netif.ReconcileTableRoute (in netif)
//   - reconcileBGPTables (provider_bgp.go)
//   - reconcileConnectedRoutes
//     (internal_connected.go)
//
// What it does:
//  1. Computes desired table routes and applies
//     each default or explicit route.
//  2. Excludes a provider family if applying a
//     route for that family fails.
//  3. Syncs provider BGP tables and internal
//     connected routes into policy tables.
func (m *Module) reconcilePolicyRoutes(
	ctx context.Context,
	log *slog.Logger,
	currentGateways gateways,
	health netif.HealthStates,
	translations map[string]wanstate.MemberTranslation,
) error {
	_, routes := m.desiredStateForPass(currentGateways, health, translations)

	var reconcileErr error

	for _, route := range routes {
		if route.Dest == defaultDestination {
			if err := reconcileTableDefault(ctx, log, route); err != nil {
				m.excludeRouteFamily(currentGateways, route.TableID, route.Family)
				reconcileErr = errors.Join(
					reconcileErr,
					fmt.Errorf(
						"reconcile default route table=%d family=%s: %w",
						route.TableID,
						route.Family,
						err,
					),
				)
			}

			continue
		}

		if err := netif.ReconcileTableRoute(ctx, log, route); err != nil {
			m.excludeRouteFamily(currentGateways, route.TableID, route.Family)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf(
					"reconcile route table=%d family=%s dest=%s: %w",
					route.TableID,
					route.Family,
					route.Dest,
					err,
				),
			)
		}
	}

	if err := m.reconcileBGPTables(ctx, log, currentGateways, health, translations); err != nil {
		reconcileErr = errors.Join(reconcileErr, err)
	}

	if err := m.reconcileConnectedRoutes(ctx, log, currentGateways); err != nil {
		reconcileErr = errors.Join(reconcileErr, err)
	}

	return reconcileErr
}

func (m *Module) desiredStateForPass(
	currentGateways gateways,
	health netif.HealthStates,
	translations map[string]wanstate.MemberTranslation,
) ([]netif.DesiredRule, []netif.RouteSpec) {
	m.tunnelReasons = m.excludeUnreadyTunnelFamilies(currentGateways, health, translations)

	return desiredState(currentGateways, health, m.cfg, translations)
}

// onMonitorEvent handles route and resync events
// on watched provider and internal links.
//
// Callstack: kernel > monitors > [wan.routes]
//
// Called by:
//
//	Env.StartModuleMonitors (monitors.go)
//
// Calls:
//   - requestRepair (wanroutes.go)
//   - ownsEndpointRouteDeletion
//     (underlay_routes.go)
//   - Module.Reconcile (wanroutes.go)
//
// What it does:
//  1. Queues repair on resync, internal
//     connected route changes, or deleted tunnel
//     endpoint routes.
//  2. Reconciles immediately when a default
//     route is added or removed, and requests a
//     full pass on main-table default changes.
func (m *Module) onMonitorEvent(ctx context.Context, log *slog.Logger, event netif.Event) {
	if event.Kind == netif.EvResync {
		m.requestRepair("interface monitor resubscribed")

		return
	}

	m.Lock()
	internal := slices.Contains(m.cfg.InternalInterfaces, event.Iface)
	m.Unlock()

	if internal &&
		(event.Kind == netif.EvRouteAdded || event.Kind == netif.EvRouteDeleted) &&
		((event.TableID == unix.RT_TABLE_MAIN && event.Via == "") ||
			(event.Kind == netif.EvRouteDeleted && event.Protocol == internalConnectedProtocol)) {
		m.requestRepair("internal connected route changed")

		return
	}

	if event.Kind == netif.EvRouteDeleted && m.ownsEndpointRouteDeletion(event) {
		log.WarnContext(
			ctx,
			"wan.routes: owned tunnel endpoint route removed",
			"family",
			event.Family,
			"table_id",
			event.TableID,
			"dest",
			event.Dest,
		)
		m.requestRepair("owned tunnel endpoint route deleted")

		return
	}

	if !isDefaultRouteEvent(event) {
		return
	}

	eventLog := log.With("kind", event.Kind.String(), "family", event.Family, "via", event.Via)
	eventLog.DebugContext(ctx, "wan.routes: default route event, reconciling")

	if err := m.Reconcile(ctx, eventLog); err != nil {
		eventLog.WarnContext(ctx, "wan.routes: reconcile after route event failed", "err", err)
	}

	if event.TableID == unix.RT_TABLE_MAIN {
		// Policy-table defaults are written by this module and must not queue another pass.
		m.requestRepair("provider main default route changed")
	}
}

func (m *Module) requestRepair(reason string) {
	if m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile(reason)
	}
}

func (m *Module) ownsDesiredRuleDeletion(
	ctx context.Context,
	log *slog.Logger,
	event netif.RuleEvent,
) bool {
	if event.Protocol != netif.OwnedRuleProtocol {
		return false
	}

	m.Lock()
	defer m.Unlock()
	discovery, err := m.discoverGateways(ctx, log)
	if err != nil {
		log.WarnContext(ctx, "wan.routes: rule deletion gateway read failed", "err", err)

		return false
	}

	health, err := netif.ReadHealthState(m.cfg.HealthStateFile)
	if err != nil {
		log.WarnContext(ctx, "wan.routes: rule deletion health read failed", "err", err)

		return false
	}

	translations := m.translationState()
	discovery.gateways = withoutExcludedFamilies(
		discovery.gateways,
		probeExclusions(m.cfg.WANs, m.familyHealth()),
	)
	m.excludeUnreadyTunnelFamilies(discovery.gateways, health, translations)

	rules, _ := desiredState(discovery.gateways, health, m.cfg, translations)
	for _, desired := range rules {
		if event.Family == desired.Family && event.Priority == desired.Priority &&
			event.TableID == desired.TableID && event.From == desired.From &&
			event.Mark == desired.Mark && event.IifName == desired.IifName &&
			event.UIDRange == desired.UIDRange {
			return true
		}
	}

	return false
}

const (
	rulesPerWANMultiplier  = 3
	catchAllRuleSlots      = 2
	routesPerWANMultiplier = 5
	extraRouteCapacity     = 1
	ruleSlotsPerWAN        = 4
)

func desiredState(
	currentGateways gateways,
	health netif.HealthStates,
	cfg Config,
	translations map[string]wanstate.MemberTranslation,
) ([]netif.DesiredRule, []netif.RouteSpec) {
	rules := make([]netif.DesiredRule, 0, len(cfg.WANs)*rulesPerWANMultiplier+catchAllRuleSlots)
	routes := make([]netif.RouteSpec, 0, len(cfg.WANs)*routesPerWANMultiplier+extraRouteCapacity)

	for _, wan := range cfg.WANs {
		wanGateways := currentGateways[wan.Key()]
		routes = appendWANDefaultRoutes(routes, wan, wanGateways, health, translations[wan.Key()])

		rules = appendWANRules(rules, wan, wanGateways, health, translations[wan.Key()])
	}

	for _, family := range []string{familyV4, familyV6} {
		if carrier := catchAllCarrier(
			cfg,
			currentGateways,
			health,
			translations,
			family,
		); carrier != nil {
			for _, iface := range cfg.InternalInterfaces {
				rules = append(
					rules,
					netif.DesiredRule{
						Family:   family,
						Priority: catchAllPriority,
						From:     "",
						Mark:     0,
						IifName:  iface,
						UIDRange: "",
						Table:    "",
						TableID:  carrier.TableID,
						Protocol: netif.OwnedRuleProtocol,
					},
				)
			}
		}
	}

	return rules, routes
}

func appendWANDefaultRoutes(
	routes []netif.RouteSpec,
	wan WAN,
	gateways gatewaySet,
	health netif.HealthStates,
	translation wanstate.MemberTranslation,
) []netif.RouteSpec {
	for _, family := range []string{familyV4, familyV6} {
		via := ""
		if gatewayReady(wan, gateways, health, translation, family) {
			via = gateways.V4
			if family == familyV6 {
				via = gateways.V6
			}
		}

		routes = append(
			routes,
			netif.RouteSpec{
				Family:   family,
				Dest:     defaultDestination,
				Via:      via,
				Dev:      wan.Iface,
				TableID:  wan.TableID,
				Metric:   0,
				Protocol: 0,
			},
		)
	}

	return routes
}

// reconcileTableDefault verifies both removal and installation before
// returning success.
func reconcileTableDefault(ctx context.Context, log *slog.Logger, desired netif.RouteSpec) error {
	if err := netif.ReconcileTableDefault(ctx, log, desired); err != nil {
		log.WarnContext(
			ctx,
			"wan.routes: default route reconciliation failed",
			"family",
			desired.Family,
			"table_id",
			desired.TableID,
			"err",
			err,
		)

		return fmt.Errorf("reconcile table default: %w", err)
	}

	routes, err := netif.ListTableRoutes(ctx, log, desired.Family, desired.TableID)
	if err != nil {
		log.WarnContext(
			ctx,
			"wan.routes: default route readback failed",
			"family",
			desired.Family,
			"table_id",
			desired.TableID,
			"err",
			err,
		)

		return fmt.Errorf("read back default route: %w", err)
	}

	matched := false

	for _, route := range routes {
		if route.Dest != defaultDestination {
			continue
		}

		if desired.Via == "" {
			return fmt.Errorf("%w: %+v", errDefaultRouteStillPresent, route)
		}

		if route.Via != desired.Via || route.Dev != desired.Dev {
			return fmt.Errorf("%w: got %+v, want %+v", errDefaultRouteDiffers, route, desired)
		}

		matched = true
	}

	if desired.Via != "" && !matched {
		return fmt.Errorf("%w: %+v", errDefaultRouteMissing, desired)
	}

	return nil
}

// discoverGateways reads every provider's default gateway in both families. A
// family whose link does not exist reads as no gateway, which is what the
// kernel holds for a link it does not have, and its error goes to
// missingLinks. Any other read error is returned with nil gateways.
func (m *Module) discoverGateways(ctx context.Context, log *slog.Logger) (gatewayDiscovery, error) {
	discovery := gatewayDiscovery{gateways: make(gateways, len(m.cfg.WANs)), missingLinks: nil}
	var gatewayErr error

	for _, wan := range m.cfg.WANs {
		wanGateways := gatewaySet{
			V4:                    "",
			V6:                    "",
			V6Routed:              wan.requiresBGP() && bgpReason(m.bgpSessionStates(wan)) == "",
			internalV4Unavailable: false,
		}

		for _, family := range []string{familyV4, familyV6} {
			if !familyConfigured(wan, family) {
				continue
			}

			gateway, err := netif.IfaceDefaultGateway(family, wan.Iface)
			if err == nil {
				if family == familyV4 {
					wanGateways.V4 = gateway
				} else {
					wanGateways.V6 = gateway
				}

				continue
			}

			wrapped := fmt.Errorf("%s %s default gateway: %w", wan.Key(), family, err)
			if netif.IsLinkNotFound(err) {
				// The provider keeps an empty gateway, so this pass installs no
				// rules for it and writes nothing to its table default. No write
				// is needed there because the kernel removed every route through
				// the device, including that default, when the device went away.
				log.WarnContext(
					ctx,
					"wan.routes: provider link missing; treating it as having no gateway",
					"wan",
					wan.Key(),
					"iface",
					wan.Iface,
					"family",
					family,
					"err",
					err,
				)
				discovery.missingLinks = errors.Join(discovery.missingLinks, wrapped)

				continue
			}

			log.WarnContext(
				ctx,
				"wan.routes: default gateway read failed",
				"wan",
				wan.Key(),
				"iface",
				wan.Iface,
				"family",
				family,
				"err",
				err,
			)
			gatewayErr = errors.Join(gatewayErr, wrapped)
		}

		discovery.gateways[wan.Key()] = wanGateways
	}

	if gatewayErr != nil {
		discovery.gateways = nil

		return discovery, gatewayErr
	}

	return discovery, nil
}

func ownedRuleSlots(cfg Config) []ruleSlot {
	slotCapacity := len(cfg.WANs)*ruleSlotsPerWAN + catchAllRuleSlots
	seenSlots := make(map[ruleSlot]bool, slotCapacity)
	slots := make([]ruleSlot, 0, slotCapacity)
	appendSlot := func(slot ruleSlot) {
		if seenSlots[slot] {
			return
		}

		seenSlots[slot] = true
		slots = append(slots, slot)
	}
	appendSlot(ruleSlot{
		family:   familyV4,
		priority: catchAllPriority,
	})
	appendSlot(ruleSlot{
		family:   familyV6,
		priority: catchAllPriority,
	})

	for _, wan := range cfg.WANs {
		appendSlot(ruleSlot{
			family:   familyV4,
			priority: wan.FwMarkPrio,
		})
		appendSlot(ruleSlot{
			family:   familyV6,
			priority: wan.FwMarkPrio,
		})
		appendSlot(ruleSlot{
			family:   familyV4,
			priority: wan.FromPrio,
		})
		appendSlot(ruleSlot{
			family:   familyV6,
			priority: wan.FromPrio,
		})
	}

	return slots
}

const defaultDestination = "default"

func watchedIfaces(cfg Config) []string {
	seenIfaces := map[string]bool{}
	ifaces := make([]string, 0, len(cfg.WANs)+1)

	appendIface := func(iface string) {
		if iface == "" || seenIfaces[iface] {
			return
		}

		seenIfaces[iface] = true
		ifaces = append(ifaces, iface)
	}
	for _, iface := range cfg.InternalInterfaces {
		appendIface(iface)
	}

	for _, wan := range cfg.WANs {
		appendIface(wan.Iface)
	}

	return ifaces
}

var (
	errNoInternalInterface            = errors.New("wan.routes: internal-interface is required")
	errNoInternalNetwork              = errors.New("wan.routes: internal-network-v4 is required")
	errTunnelRequiresAddressStateFile = errors.New(
		"wan.routes: tunnel provider requires the addresses module state_file",
	)
	errDefaultRouteStillPresent = errors.New("default route still present after removal")
	errDefaultRouteDiffers      = errors.New("default route differs after reconciliation")
	errDefaultRouteMissing      = errors.New("default route missing after reconciliation")
	errDuplicateConnectionID    = errors.New("duplicate connection ID")
	errDuplicateRuleSlot        = errors.New("duplicate rule slot")
	errConnectionIDRequired     = errors.New("connection ID is required")
	errIfaceRequired            = errors.New("iface is required")
	errTableIDPositive          = errors.New("table_id must be > 0")
	errFwMarkPositive           = errors.New("fw_mark must be > 0")
	errFwMarkPrioPositive       = errors.New("fw_mark_prio must be > 0")
	errFromPrioPositive         = errors.New("from_prio must be > 0")
	errPriorityEqualsCatchAll   = errors.New(
		"rule priorities must not equal catch-all priority",
	)
	errInvalidConfigType = errors.New("wan.routes: invalid config type")
)

func validateConfig(cfg Config) error {
	if len(cfg.InternalInterfaces) == 0 {
		slog.Warn("wan.routes: missing internal-interface")

		return errNoInternalInterface
	}

	if len(cfg.InternalNetworksV4) == 0 {
		slog.Warn("wan.routes: missing internal-network-v4")

		return errNoInternalNetwork
	}

	seenIDs := make(map[string]bool, len(cfg.WANs))
	seenSlots := map[ruleSlot]bool{}

	for idx, wan := range cfg.WANs {
		if err := validateWAN(wan); err != nil {
			return fmt.Errorf("wan.routes.wan[%d]: %w", idx, err)
		}

		if err := validateTunnelWAN(cfg, wan); err != nil {
			return fmt.Errorf("wan.routes.wan[%d]: %w", idx, err)
		}

		if seenIDs[wan.Key()] {
			slog.Warn("wan.routes: duplicate connection ID", "connection_id", wan.Key())

			return fmt.Errorf("wan.routes.wan[%d]: %w %q", idx, errDuplicateConnectionID, wan.Key())
		}

		seenIDs[wan.Key()] = true
		for _, slot := range wanRuleSlots(wan) {
			if seenSlots[slot] {
				slog.Warn(
					"wan.routes: duplicate rule slot",
					"family",
					slot.family,
					"priority",
					slot.priority,
				)

				return fmt.Errorf(
					"wan.routes.wan[%d]: %w family=%s priority=%d",
					idx,
					errDuplicateRuleSlot,
					slot.family,
					slot.priority,
				)
			}

			seenSlots[slot] = true
		}
	}

	return nil
}

// validateWAN checks the structure of one provider's entry. The set-wide checks
// (unique routing numbers, no reserved table, a weight of at least one) run at
// load time in networkjson, because they need every provider at once and the
// reserved list beside them.
func validateWAN(wan WAN) error {
	if wan.Key() == "" {
		return errConnectionIDRequired
	}

	if wan.Iface == "" {
		return errIfaceRequired
	}

	if wan.TableID <= 0 {
		return errTableIDPositive
	}

	if wan.FwMark == 0 {
		return errFwMarkPositive
	}

	if wan.FwMarkPrio <= 0 {
		return errFwMarkPrioPositive
	}

	if wan.FromPrio <= 0 {
		return errFromPrioPositive
	}

	if wan.FwMarkPrio == catchAllPriority || wan.FromPrio == catchAllPriority {
		slog.Warn("wanroutes: rule priority matches catch-all", "priority", catchAllPriority)

		return fmt.Errorf("%w %d", errPriorityEqualsCatchAll, catchAllPriority)
	}

	return nil
}

func wanRuleSlots(wan WAN) []ruleSlot {
	return []ruleSlot{
		{family: familyV4, priority: wan.FwMarkPrio},
		{family: familyV6, priority: wan.FwMarkPrio},
		{family: familyV4, priority: wan.FromPrio},
		{family: familyV6, priority: wan.FromPrio},
	}
}

func isDefaultRouteEvent(event netif.Event) bool {
	if event.Dest != defaultDestination {
		return false
	}

	return event.Kind == netif.EvRouteAdded || event.Kind == netif.EvRouteDeleted
}

func (c Config) withDefaults() Config {
	if c.HealthStateFile == "" && len(c.WANs) > 0 {
		c.HealthStateFile = netif.DefaultHealthStatePath
	}

	return c
}

func init() {
	controller.Register(
		moduleName,
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return New(cfg)
		},
	)
}

func (m *Module) startMonitors(ctx context.Context) {
	monitorCtx, cancel := context.WithCancel(ctx)
	m.stopMonitors = cancel
	m.Env.StartModuleMonitors(
		monitorCtx,
		m.Log,
		moduleName,
		watchedIfaces(m.cfg),
		m.Env.ConfiguredConnections(),
		m.onMonitorEvent,
	)
}
