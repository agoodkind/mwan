// Package wanroutes ports the MWAN update-routes policy-routing inventory into
// an ifmgr module.
package wanroutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/wanstate"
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

// Config is the parsed [ifmgr.modules.wan.routes] runtime config.
type Config struct {
	InternalIface   string
	InternalNetV4   string
	HealthStateFile string
	WANs            []WAN
}

// ModuleConfigName returns the registry key for this module's config block.
func (Config) ModuleConfigName() string { return moduleName }

// WAN is one configured uplink and its owned policy-routing slots. The
// embedded ifmgr.WANRef carries the shared per-WAN identity (Name, Iface); the
// remaining fields are the wan.routes-specific per-WAN routing and steering
// data.
type WAN struct {
	ifmgr.WANRef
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
	V4       string
	V6       string
	V6Routed bool
}

type gateways map[string]gatewaySet

type ruleSlot struct {
	family   string
	priority int
}

// Module owns the WAN policy-routing rules and routes.
type Module struct {
	ifmgr.BaseModule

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

// gatewayDiscovery is one pass's gateway read. A provider whose link does not
// exist holds empty gateways, and missingLinks joins one error per family
// read that found no link.
type gatewayDiscovery struct {
	gateways     gateways
	missingLinks error
}

// Reconfigure validates replacement routing settings. A change to
// monitored interfaces makes WAN routing restart its link monitors.
func (m *Module) Reconfigure(ctx context.Context, settings ifmgr.ModuleConfig) error {
	cfg, ok := settings.(Config)
	if !ok {
		m.Log.ErrorContext(
			ctx,
			"invalid module settings",
			"err",
			ifmgr.ErrReloadSettings,
			"type",
			fmt.Sprintf("%T", settings),
		)

		return fmt.Errorf("%w: wanroutes received %T", ifmgr.ErrReloadSettings, settings)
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

// Init implements ifmgr.Module.
func (m *Module) Init(ctx context.Context, env *ifmgr.Env) error {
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
			"%w: wan.routes: no [ifmgr.modules.wan.routes] section",
			ifmgr.ErrModuleDisabled,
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

			return fmt.Errorf(
				"wan.routes: tunnel provider %s requires the addresses module state_file",
				wan.Key(),
			)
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

// Reconcile implements ifmgr.Module.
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
	for _, rule := range rules {
		if rule.Priority != catchAllPriority {
			continue
		}

		if err := netif.ReconcileRules(ctx, log, []netif.DesiredRule{rule}); err != nil {
			for _, wan := range m.cfg.WANs {
				m.excludeRouteFamily(currentGateways, wan.TableID, rule.Family)
			}

			reconcileErr = errors.Join(reconcileErr, fmt.Errorf("reconcile fallback rule: %w", err))
		}
	}

	rules, _ = m.desiredStateForPass(currentGateways, health, translations)
	if err := removeDisabledRuleSlots(ctx, log, m.cfg, rules); err != nil {
		// A stale policy rule can override any provider selected by steering.
		clear(currentGateways)
		reconcileErr = errors.Join(reconcileErr, err)
	}

	m.publishLiveState(currentGateways, health, translations)

	return reconcileErr
}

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

	if err := reconcileConnectedRoutes(ctx, log, m.cfg); err != nil {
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

func (m *Module) onMonitorEvent(ctx context.Context, log *slog.Logger, event netif.Event) {
	if event.Kind == netif.EvResync {
		m.requestRepair("interface monitor resubscribed")
		return
	}

	m.Lock()
	internalIface := m.cfg.InternalIface
	m.Unlock()
	if event.Iface == internalIface && event.Family == familyV6 &&
		(event.Kind == netif.EvRouteAdded || event.Kind == netif.EvRouteDeleted) &&
		((event.TableID == unix.RT_TABLE_MAIN && event.Via == "") ||
			(event.Kind == netif.EvRouteDeleted && event.Protocol == internalConnectedProtocol)) {
		m.requestRepair("internal IPv6 connected route changed")

		return
	}

	if event.Kind == netif.EvRouteDeleted && m.ownsInternalRouteDeletion(event) {
		log.WarnContext(
			ctx,
			"wan.routes: owned return route removed",
			"family",
			event.Family,
			"table_id",
			event.TableID,
			"dest",
			event.Dest,
		)
		m.requestRepair("owned return route deleted")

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

func (m *Module) ownsInternalRouteDeletion(event netif.Event) bool {
	m.Lock()
	defer m.Unlock()
	if event.Iface != m.cfg.InternalIface || event.Dest == defaultDestination {
		return false
	}

	for _, wan := range m.cfg.WANs {
		for _, desired := range appendWANInternalRoutes(nil, m.cfg, wan) {
			protocol := desired.Protocol
			if protocol == 0 {
				protocol = unix.RTPROT_BOOT
			}

			if event.Family == desired.Family && event.Dest == desired.Dest &&
				event.Via == desired.Via && event.TableID == desired.TableID &&
				event.Metric == desired.Metric && event.Protocol == protocol {
				return true
			}
		}
	}

	return false
}

func (m *Module) ownsDesiredRuleDeletion(
	ctx context.Context,
	log *slog.Logger,
	event netif.RuleEvent,
) bool {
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

func desiredState(
	currentGateways gateways,
	health netif.HealthStates,
	cfg Config,
	translations map[string]wanstate.MemberTranslation,
) ([]netif.DesiredRule, []netif.RouteSpec) {
	rules := make([]netif.DesiredRule, 0, len(cfg.WANs)*3+2)
	routes := make([]netif.RouteSpec, 0, len(cfg.WANs)*5+1)

	for _, wan := range cfg.WANs {
		wanGateways := currentGateways[wan.Key()]
		routes = appendWANDefaultRoutes(routes, wan, wanGateways, health, translations[wan.Key()])
		routes = appendWANInternalRoutes(routes, cfg, wan)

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
			rules = append(
				rules,
				netif.DesiredRule{
					Family:   family,
					Priority: catchAllPriority,
					From:     "",
					Mark:     0,
					IifName:  cfg.InternalIface,
					UIDRange: "",
					Table:    "",
					TableID:  carrier.TableID,
				},
			)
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
		if familyReady(wan, gateways, health, translation, family) {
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

// reconcileTableDefault verifies both removal and installation before returning success.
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
			return fmt.Errorf("default route still present after removal: %+v", route)
		}

		if route.Via != desired.Via || route.Dev != desired.Dev {
			return fmt.Errorf(
				"default route differs after reconciliation: got %+v, want %+v",
				route,
				desired,
			)
		}

		matched = true
	}

	if desired.Via != "" && !matched {
		return fmt.Errorf("default route missing after reconciliation: %+v", desired)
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
			V4:       "",
			V6:       "",
			V6Routed: wan.requiresBGP() && bgpReason(m.bgpSessionStates(wan)) == "",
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
	seenSlots := make(map[ruleSlot]bool, len(cfg.WANs)*4+2)
	slots := make([]ruleSlot, 0, len(cfg.WANs)*4+2)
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
	appendIface(cfg.InternalIface)

	for _, wan := range cfg.WANs {
		appendIface(wan.Iface)
	}

	return ifaces
}

func validateConfig(cfg Config) error {
	if cfg.InternalIface == "" {
		slog.Warn("wan.routes: missing internal_iface")
		return fmt.Errorf("wan.routes: internal_iface is required")
	}

	if cfg.InternalNetV4 == "" {
		slog.Warn("wan.routes: missing internal_net_v4")
		return fmt.Errorf("wan.routes: internal_net_v4 is required")
	}

	seenIDs := make(map[string]bool, len(cfg.WANs))
	seenSlots := map[ruleSlot]bool{}

	for i, wan := range cfg.WANs {
		if err := validateWAN(wan); err != nil {
			return fmt.Errorf("wan.routes.wan[%d]: %w", i, err)
		}

		if err := validateTunnelWAN(cfg, wan); err != nil {
			return fmt.Errorf("wan.routes.wan[%d]: %w", i, err)
		}

		if seenIDs[wan.Key()] {
			slog.Warn("wan.routes: duplicate connection ID", "connection_id", wan.Key())
			return fmt.Errorf("wan.routes.wan[%d]: duplicate connection ID %q", i, wan.Key())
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
					"wan.routes.wan[%d]: duplicate rule slot family=%s priority=%d",
					i,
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
		return fmt.Errorf("connection ID is required")
	}

	if wan.Iface == "" {
		return fmt.Errorf("iface is required")
	}

	if wan.TableID <= 0 {
		return fmt.Errorf("table_id must be > 0")
	}

	if wan.FwMark == 0 {
		return fmt.Errorf("fw_mark must be > 0")
	}

	if wan.FwMarkPrio <= 0 {
		return fmt.Errorf("fw_mark_prio must be > 0")
	}

	if wan.FromPrio <= 0 {
		return fmt.Errorf("from_prio must be > 0")
	}

	if wan.FwMarkPrio == catchAllPriority || wan.FromPrio == catchAllPriority {
		return fmt.Errorf(
			"rule priorities must not equal the catch-all priority %d",
			catchAllPriority,
		)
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

// New is the Constructor registered with ifmgr.
func New(cfg ifmgr.ModuleConfig) (ifmgr.Module, error) {
	c := Config{
		InternalIface:   "",
		InternalNetV4:   "",
		HealthStateFile: "",
		WANs:            nil,
	}

	if cfg != nil {
		typedConfig, ok := cfg.(Config)
		if !ok {
			return nil, fmt.Errorf("wan.routes: invalid config type %T", cfg)
		}

		c = typedConfig
	}

	return &Module{
		stopMonitors:   nil,
		BaseModule:     ifmgr.NewBaseModule(moduleName),
		cfg:            c.withDefaults(),
		ownedAddresses: nil,
		endpointRoutes: nil,
		endpointWatch:  nil,
		tunnelReasons:  nil,
		probeReasons:   nil,
	}, nil
}

func (c Config) withDefaults() Config {
	if c.HealthStateFile == "" && len(c.WANs) > 0 {
		c.HealthStateFile = netif.DefaultHealthStatePath
	}

	return c
}

func init() { ifmgr.Register(moduleName, New) }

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
