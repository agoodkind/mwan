// Package steering assigns each new connection to a provider. It owns the nft
// table and chain that carry the balancing rules, computes the split from the
// active tier's healthy providers and their weights, and reprograms the chain on
// every reconcile.
//
// It reads routing and translation readiness before assigning marks.
// It never deletes a table or a chain, so
// the kernel keeps marking on the last programmed rules across a binary swap.
package steering

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

const (
	moduleName = "steering"

	// maxSlots bounds the sum of the configured weights. The sum becomes the
	// generator's modulus and the map's element count, so a runaway weight in
	// inventory would otherwise build a map with millions of entries inside one
	// netlink batch. A gateway with a handful of providers never approaches it.
	maxSlots = 1024
)

// readHealthFunc is the health-state seam. Injecting it lets module tests run
// against a verdict set without a file on disk.
type readHealthFunc func(path string) (netif.HealthStates, error)

// Member is one provider as the balancer sees it: the shared identity, the mark
// that selects its routing table, the tier it sits in, and its share of that
// tier.
type Member struct {
	ifmgr.WANRef
	SelectionEnabled *bool
	TranslationV6    *config.IPv6Translation
	Mark             uint32
	Tier             uint8
	Weight           int
}

// Config uses provider and network settings from the shared configuration.
type Config struct {
	InternalIface   string
	InternalNetV4   string
	InternalPrefix  string
	HashMode        string
	HealthStateFile string
	Members         []Member
}

// ModuleConfigName returns the registry key for this module's config block.
func (Config) ModuleConfigName() string { return moduleName }

// Module owns the inet steering table and its prerouting chain.
type Module struct {
	ifmgr.BaseModule

	cfg          Config
	stopMonitors context.CancelFunc

	// Parsed once at Init from cfg.
	internalNetV4  netip.Prefix
	internalPrefix netip.Prefix
	mode           hashMode

	// Injectable seams (real implementations wired at Init when nil).
	apply         applier
	readHealth    readHealthFunc
	readConnected func(context.Context, *slog.Logger, string) (
		map[netip.Prefix]netif.CurrentRoute,
		error,
	)
}

// Reconfigure validates replacement steering settings. Changing an
// internal interface from lan0 to lan1 restarts link monitors.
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

		return fmt.Errorf("%w: steering received %T", ifmgr.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()
	previous := []string{m.cfg.InternalIface}
	old := m.cfg
	m.cfg = cfg.withDefaults()
	if err := m.parse(); err != nil {
		m.cfg = old
		return err
	}

	if !slices.Equal(previous, []string{cfg.InternalIface}) {
		m.stopMonitors()
		m.startMonitors(ctx)
	}

	return nil
}

// Init implements ifmgr.Module. It self-disables when the provider list is
// empty, so the wan role can list the module unconditionally.
func (m *Module) Init(ctx context.Context, env *ifmgr.Env) error {
	log := m.InitBase(env, "module", moduleName)
	log.InfoContext(
		ctx,
		"steering: Init",
		"member_count",
		len(m.cfg.Members),
		"hash_mode",
		m.cfg.HashMode,
		"health_state_file",
		m.cfg.HealthStateFile,
	)

	if len(m.cfg.Members) == 0 {
		log.WarnContext(ctx, "steering: no providers configured; disabling module")
		return fmt.Errorf("%w: steering: no providers", ifmgr.ErrModuleDisabled)
	}

	if err := m.parse(); err != nil {
		log.WarnContext(ctx, "steering: config parse failed", "err", err)
		return err
	}

	if m.apply == nil {
		m.apply = newNFTApplier()
	}

	if m.readHealth == nil {
		m.readHealth = netif.ReadHealthState
	}

	if m.readConnected == nil {
		m.readConnected = netif.ListConnectedIPv6Routes
	}

	// The rules match on the internal link by name, so a link that comes back
	// with a new index needs the chain rewritten. The provider links are not
	// watched: a provider going away is a health verdict, which the health
	// module owns and which already drives a reconcile.
	m.startMonitors(ctx)

	// The recover keeps a monitor panic from taking down the daemon.
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(ctx, "steering: nft-watch panicked", "err", fmt.Sprint(recovered))
			}
		}()
		m.watchNFTChanges(ctx, log)
	}()

	return nil
}

func (m *Module) parse() error {
	if err := validateConfig(m.cfg); err != nil {
		return err
	}

	internalNetV4, err := netip.ParsePrefix(m.cfg.InternalNetV4)
	if err != nil {
		slog.Warn("steering: invalid internal_net_v4", "value", m.cfg.InternalNetV4, "err", err)
		return fmt.Errorf("steering: internal_net_v4 %q: %w", m.cfg.InternalNetV4, err)
	}

	if !internalNetV4.Addr().Is4() {
		return fmt.Errorf("steering: internal_net_v4 %q is not IPv4", m.cfg.InternalNetV4)
	}

	internalPrefix, err := netip.ParsePrefix(m.cfg.InternalPrefix)
	if err != nil {
		slog.Warn("steering: invalid internal_prefix", "value", m.cfg.InternalPrefix, "err", err)
		return fmt.Errorf("steering: internal_prefix %q: %w", m.cfg.InternalPrefix, err)
	}

	if internalPrefix.Addr().Is4() {
		return fmt.Errorf("steering: internal_prefix %q is not IPv6", m.cfg.InternalPrefix)
	}

	m.internalNetV4 = internalNetV4.Masked()
	m.internalPrefix = internalPrefix.Masked()
	m.mode = hashMode(m.cfg.HashMode)

	return nil
}

// validateConfig rejects a configuration the module cannot program. The
// set-wide routing-number checks run at load time in networkjson; what is left
// here is what this module alone needs.
func validateConfig(cfg Config) error {
	if cfg.InternalIface == "" {
		slog.Warn("steering: missing internal_iface")
		return fmt.Errorf("steering: internal_iface is required")
	}

	switch hashMode(cfg.HashMode) {
	case hashModeRandom, hashModeSource, hashModeSourceDestination:
	default:
		slog.Warn("steering: unknown hash mode", "value", cfg.HashMode)

		return fmt.Errorf(
			"steering: hash_mode %q is not one of random, source, source-destination",
			cfg.HashMode,
		)
	}

	seenIDs := make(map[string]bool, len(cfg.Members))
	weightSum := 0

	for i, member := range cfg.Members {
		if member.Key() == "" {
			return fmt.Errorf("steering: member[%d]: connection ID is required", i)
		}

		if member.Iface == "" {
			return fmt.Errorf("steering: member[%d] (%s): iface is required", i, member.Key())
		}

		if seenIDs[member.Key()] {
			return fmt.Errorf("steering: member[%d]: duplicate connection ID %q", i, member.Key())
		}

		seenIDs[member.Key()] = true
		if member.Mark == 0 {
			return fmt.Errorf("steering: member[%d] (%s): mark must be > 0", i, member.Key())
		}

		if member.Weight < 1 {
			return fmt.Errorf("steering: member[%d] (%s): weight must be >= 1", i, member.Key())
		}

		weightSum += member.Weight
	}

	if weightSum > maxSlots {
		return fmt.Errorf(
			"steering: weights sum to %d, above the %d the balancer programs",
			weightSum,
			maxSlots,
		)
	}

	return nil
}

// Reconcile implements ifmgr.Module. It reads the current verdicts, computes
// the split across the active tier, and replaces the chain's contents with it.
// The applier is called even when nothing is healthy, so a stale split is
// cleared rather than left marking traffic at a provider that failed.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare steering forwarding change: %w", err)
	}

	log = log.With("op", "reconcile")

	health, err := m.readHealth(m.cfg.HealthStateFile)
	if err != nil {
		log.WarnContext(ctx, "steering: ReadHealthState failed", "err", err)
		return fmt.Errorf("read health state %q: %w", m.cfg.HealthStateFile, err)
	}

	connected, ipv6RouteErrors := m.readConnected(ctx, log, m.cfg.InternalIface)
	if ipv6RouteErrors != nil {
		ipv6RouteErrors = fmt.Errorf(
			"read internal IPv6 routes on %s: %w",
			m.cfg.InternalIface,
			ipv6RouteErrors,
		)
		connected = nil
	}

	desired := m.desiredRules(health, connected)
	if applyErr := m.apply.Apply(ctx, log, desired); applyErr != nil {
		return fmt.Errorf("apply: %w", applyErr)
	}

	if ipv6RouteErrors != nil {
		return fmt.Errorf("update IPv6 steering: %w", ifmgr.IPv6ForwardingFailure(ipv6RouteErrors))
	}

	return nil
}

// desiredRules selects each family's active tier from the routing module's ready providers.
func (m *Module) desiredRules(
	health netif.HealthStates,
	connected map[netip.Prefix]netif.CurrentRoute,
) []steerRule {
	if m.Env == nil || m.Env.LiveState == nil {
		return nil
	}

	snapshot := m.Env.LiveState.Snapshot()

	return m.rulesForSnapshot(health, snapshot, connected)
}

func (m *Module) rulesForSnapshot(
	health netif.HealthStates,
	snapshot wanstate.Snapshot,
	connected map[netip.Prefix]netif.CurrentRoute,
) []steerRule {
	v4 := make([]Member, 0, len(m.cfg.Members))
	v6 := make([]Member, 0, len(m.cfg.Members))
	eligibleV4 := make(map[uint32]bool, len(m.cfg.Members))

	eligibleV6 := make(map[uint32]bool, len(m.cfg.Members))
	for _, member := range m.cfg.Members {
		selectionEnabled := config.ConnectionSelectionEnabled(member.SelectionEnabled)
		routing := snapshot.Routing[member.Key()]
		translation := snapshot.Translation[member.Key()]
		if routing.V4Ready && translation.V4.Ready &&
			netif.HealthIsHealthy(health.State(member.Key())) {
			eligibleV4[member.Mark] = true
			if selectionEnabled {
				v4 = append(v4, member)
			}
		}

		if routing.V6Ready && translation.V6.Ready &&
			netif.HealthIsHealthy(health.State(member.Key())) {
			eligibleV6[member.Mark] = true
			if selectionEnabled {
				v6 = append(v6, member)
			}
		}
	}

	assignV4, _ := balancerFor(v4, health)
	assignV6, _ := balancerFor(v6, health)

	return buildRules(ruleInput{
		InternalIface:  m.cfg.InternalIface,
		InternalNetV4:  m.internalNetV4,
		InternalPrefix: m.internalPrefix,
		ConnectedV6:    connected,
		Mode:           m.mode,
		AssignV4:       assignV4,
		AssignV6:       assignV6,
		Members:        m.cfg.Members,
		EligibleV4:     eligibleV4,
		EligibleV6:     eligibleV6,
	})
}

// onMonitorEvent reconciles when the internal link changes state. The rules
// match that link by name, so a link that goes down and comes back needs the
// chain rewritten against its new index.
func (m *Module) onMonitorEvent(ctx context.Context, log *slog.Logger, event netif.Event) {
	linkChanged := event.Kind == netif.EvLinkUp || event.Kind == netif.EvLinkDown ||
		event.Kind == netif.EvResync
	connectedChanged := event.Family == "inet6" && event.TableID == unix.RT_TABLE_MAIN &&
		event.Via == "" && (event.Kind == netif.EvRouteAdded || event.Kind == netif.EvRouteDeleted)
	if !linkChanged && !connectedChanged {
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

// New is the Constructor registered with ifmgr.
func New(cfg ifmgr.ModuleConfig) (ifmgr.Module, error) {
	c := Config{
		InternalIface:   "",
		InternalNetV4:   "",
		InternalPrefix:  "",
		HashMode:        "",
		HealthStateFile: "",
		Members:         nil,
	}
	if cfg != nil {
		typedConfig, ok := cfg.(Config)
		if !ok {
			return nil, fmt.Errorf("steering: invalid config type %T", cfg)
		}

		c = typedConfig
	}

	return newConfiguredModule(c), nil
}

func newConfiguredModule(configuration Config) *Module {
	return &Module{
		stopMonitors:   nil,
		BaseModule:     ifmgr.NewBaseModule(moduleName),
		cfg:            configuration.withDefaults(),
		internalNetV4:  netip.Prefix{},
		internalPrefix: netip.Prefix{},
		mode:           "",
		apply:          nil,
		readHealth:     nil,
		readConnected:  nil,
	}
}

func (c Config) withDefaults() Config {
	if c.HealthStateFile == "" && len(c.Members) > 0 {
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
		[]string{m.cfg.InternalIface},
		m.Env.ConfiguredConnections(),
		m.onMonitorEvent,
	)
}
