// Package restconf publishes validated WAN configuration and live operational
// state to sysrepo for RESTCONF readers.
package restconf

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/health"
	"goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/networkjson"
)

const wanconfigPublishTimeout = 10 * time.Second

// Service manages the active sysrepo publication surface across startup,
// SIGHUP reload, and shutdown.
//
// Daemon startup creates one Service per process, calls Start after preparing
// the controller, replaces the published tree on SIGHUP reload, and calls Stop
// during shutdown.
type Service struct {
	log          *slog.Logger
	store        *wanstate.Store
	readBGPPeers BGPPeerReader
	surface      *Surface
	mu           sync.Mutex
}

// New constructs a RESTCONF publisher Service backed by store.
//
// Startup calls New before Start binds the initial configuration snapshot and
// runtime context. Passing a non-nil readBGPPeers reads internal BGP peer
// state on demand for operational datastore queries.
//
// Example:
//
//	Daemon startup creates one Service so RESTCONF publication starts only when
//	[wanconfig] publish = true is enabled in config.toml.
func New(log *slog.Logger, store *wanstate.Store, readBGPPeers BGPPeerReader) *Service {
	return &Service{
		log:          log,
		store:        store,
		readBGPPeers: readBGPPeers,
		surface:      nil,
		mu:           sync.Mutex{},
	}
}

// Name returns the service identifier for daemon lifecycle logging.
//
// Daemon startup reads Name when logging service start and shutdown events.
//
// Example:
//
//	Startup logs show component "restconf" when sysrepo publication starts.
func (*Service) Name() string {
	return "restconf"
}

// Start publishes cfg and moduleConfigs to sysrepo when cfg.Wanconfig.Publish
// is enabled.
//
// Calling Start while a prior Surface is active closes the previous surface
// before starting the new one.
//
// Example:
//
//	When [wanconfig] publish = true is configured, Start connects to sysrepo,
//	writes running configuration, and registers operational state providers.
func (s *Service) Start(
	ctx context.Context,
	cfg *config.Config,
	moduleConfigs controller.ModuleConfigSet,
	rejections []networkjson.Rejection,
) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.surface != nil {
		s.surface.Close()
		s.surface = nil
	}

	s.surface = StartSurface(ctx, s.log, cfg, moduleConfigs, rejections, s.store, s.readBGPPeers)
}

// Stop cancels active publication and removes any registered state observer.
//
// Daemon shutdown calls Stop so sysrepo callbacks stop before the process
// exits.
//
// Example:
//
//	Receiving SIGTERM calls Stop and blocks until sysrepo closes cleanly.
func (s *Service) Stop() {
	s.mu.Lock()
	surface := s.surface
	s.surface = nil
	s.mu.Unlock()

	if surface != nil {
		surface.Close()
	}
}

// Surface owns one running sysrepo publication goroutine and state observer.
type Surface struct {
	store        *wanstate.Store
	readBGPPeers BGPPeerReader
	log          *slog.Logger
	done         chan struct{}
	stop         context.CancelFunc
	unobserve    func()
}

// Close cancels publication before removing the state observer.
//
// Call Close after the gateway stops publishing updates.
//
// Example:
//
//	surface.Close()
//	// Effect:
//	// Cancels publication and removes the state observer before returning.
func (s *Surface) Close() {
	if s.stop != nil {
		s.stop()
		<-s.done
	}

	if s.unobserve != nil {
		s.unobserve()
	}
}

// StartSurface starts one sysrepo publication surface when publishing is
// enabled in cfg.
//
// It returns nil when cfg.Wanconfig.Publish is false, when projection fails,
// or when the active role has neither WAN configuration nor observations to
// publish.
//
// Example:
//
//	A SIGHUP reload closes the old Surface and calls StartSurface with the
//	validated network document and updated rejection list.
func StartSurface(
	ctx context.Context,
	logger *slog.Logger,
	cfg *config.Config,
	moduleConfigs controller.ModuleConfigSet,
	rejections []networkjson.Rejection,
	store *wanstate.Store,
	readBGPPeers BGPPeerReader,
) *Surface {
	if !cfg.Wanconfig.Publish {
		return nil
	}

	log := logger.With("component", "wanconfig")
	gateway, gatewayAvailable, err := GatewayFromModuleConfigs(cfg, moduleConfigs)
	if err != nil {
		log.ErrorContext(ctx, "wanconfig: projection from module configs failed", "err", err)

		return nil
	}

	if !gatewayAvailable {
		healthConfig, configured := moduleConfigs["health"].(health.Config)
		if !configured || healthConfig.Observations == nil {
			log.InfoContext(ctx, "wanconfig: this role has no wan config to publish")

			return nil
		}
	}

	surfaceCtx, stopSurface := context.WithCancel(ctx)
	surface := &Surface{
		store:        store,
		readBGPPeers: readBGPPeers,
		log:          log,
		stop:         stopSurface,
		done:         make(chan struct{}),
		unobserve:    nil,
	}
	var notifier *SurfaceNotifier
	if gatewayAvailable {
		notifier = NewSurfaceNotifier(log, gateway)
		surface.unobserve = store.Observe(notifier)
	}

	go func() {
		defer close(surface.done)
		if surface.unobserve != nil {
			defer surface.unobserve()
		}

		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					surfaceCtx,
					"wanconfig: initialization panicked; management surface disabled",
					"err",
					fmt.Sprint(recovered),
				)
			}
		}()
		surface.initialize(surfaceCtx, gateway, rejections, notifier)
	}()

	return surface
}

func (s *Surface) initialize(
	ctx context.Context,
	gateway wanconfig.Gateway,
	rejections []networkjson.Rejection,
	notifier *SurfaceNotifier,
) {
	if ctx.Err() != nil {
		return
	}

	pub, err := yangpub.New(s.log)
	if err != nil {
		s.log.ErrorContext(
			ctx,
			"wanconfig: datastore unavailable; management surface disabled",
			"err",
			err,
		)

		return
	}

	defer func() {
		if err := pub.Close(); err != nil {
			s.log.Error("wanconfig: datastore close failed", "err", err)
		}
	}()
	if ctx.Err() != nil {
		return
	}

	if notifier == nil {
		s.initializeObservation(ctx, pub)

		return
	}

	s.initializePublished(ctx, pub, gateway, rejections, notifier)
}

func (s *Surface) initializeObservation(
	ctx context.Context,
	pub yangpub.Publisher,
) {
	if err := registerObservationProvider(ctx, pub, s.store); err != nil {
		s.log.ErrorContext(ctx, "wanconfig: observation provider registration failed", "err", err)

		return
	}

	<-ctx.Done()
}

func (s *Surface) initializePublished(
	ctx context.Context,
	pub yangpub.Publisher,
	gateway wanconfig.Gateway,
	rejections []networkjson.Rejection,
	notifier *SurfaceNotifier,
) {
	publishCtx, cancel := context.WithTimeout(ctx, wanconfigPublishTimeout)
	_ = wanconfig.Publish(publishCtx, s.log, RunningReplacer{Pub: pub}, gateway)
	cancel()
	if ctx.Err() != nil {
		return
	}

	ownCtx, ownCancel := context.WithTimeout(ctx, wanconfigPublishTimeout)
	ownPublishedModules(ownCtx, s.log, pub)
	ownCancel()
	if ctx.Err() != nil {
		return
	}

	senderCtx, stopSender := context.WithCancel(ctx)
	senderDone := StartNotifierSender(senderCtx, s.log, notifier, pub)
	defer func() {
		stopSender()
		<-senderDone
	}()
	if err := RegisterLiveStateProviders(
		ctx,
		s.log,
		pub,
		s.store,
		gateway,
		rejections,
		s.readBGPPeers,
	); err != nil {
		s.log.ErrorContext(
			ctx,
			"wanconfig: provider registration failed; management surface disabled",
			"err",
			err,
		)

		return
	}

	if ctx.Err() != nil {
		return
	}

	s.log.InfoContext(
		ctx,
		"wanconfig: live-state providers registered",
		"members",
		len(gateway.Members),
	)
	<-ctx.Done()
}

func clampUint16(value int) uint16 {
	if value < 0 {
		return 0
	}

	if value > int(^uint16(0)) {
		return ^uint16(0)
	}

	return uint16(value)
}

func clampUint8(value int) uint8 {
	if value < 0 {
		return 0
	}

	if value > int(^uint8(0)) {
		return ^uint8(0)
	}

	return uint8(value)
}

// Widen values before comparing with uint32 limits on 32-bit systems.
func clampUint32(value int) uint32 {
	if value < 0 {
		return 0
	}

	if uint64(value) > uint64(^uint32(0)) {
		return ^uint32(0)
	}

	return uint32(value)
}

// RunningReplacer replaces all owned subtrees in one sysrepo transaction.
type RunningReplacer struct {
	Pub yangpub.Publisher
}

// ReplaceConfig writes items into the running datastore under ownedPaths.
//
// wanconfig.Publish invokes ReplaceConfig when applying a projected gateway
// tree to sysrepo.
//
// Example:
//
//	Publishing a WAN gateway replaces /ietf-interfaces:interfaces items in a
//	single sysrepo running datastore transaction.
func (r RunningReplacer) ReplaceConfig(
	ctx context.Context,
	ownedPaths []string,
	items []wanconfig.Item,
) error {
	published := make([]yangpub.Item, 0, len(items))
	for _, item := range items {
		published = append(published, yangpub.Item{Path: item.Path, Value: item.Value})
	}

	if err := r.Pub.ReplaceItems(ctx, yangpub.DatastoreRunning, ownedPaths, published); err != nil {
		slog.ErrorContext(
			ctx,
			"wanconfig: datastore replace failed",
			"items",
			len(published),
			"err",
			err,
		)

		return fmt.Errorf("replace running config: %w", err)
	}

	return nil
}

// GatewayFromModuleConfigs builds the published tree from WAN modules.
//
// The routing module provides interface data. Other modules provide probes,
// firewall, translation, and ownership settings. A health module adds probe
// data for WANs with health checks.
//
// Example:
//
//	Building a gateway tree from wan.routes and health module configs produces
//	a wanconfig.Gateway ready for sysrepo publication.
func GatewayFromModuleConfigs(
	cfg *config.Config,
	configs controller.ModuleConfigSet,
) (wanconfig.Gateway, bool, error) {
	var none wanconfig.Gateway

	routesCfg, isRoutes := configs["wan.routes"].(wanroutes.Config)
	if !isRoutes || len(routesCfg.WANs) == 0 {
		return none, false, nil
	}

	group, err := groupSettings(cfg, routesCfg, configs)
	if err != nil {
		return none, false, err
	}

	probed := map[string]bool{}

	if healthCfg, isHealth := configs["health"].(health.Config); isHealth {
		for _, wan := range healthCfg.WANs {
			probed[wan.Key()] = true
		}
	}

	var explicitConnectionIDs map[string]connectionid.ID
	if cfg != nil {
		explicitConnectionIDs = cfg.Daemon.ExplicitConnectionIDs
	}

	gateway := wanconfig.Gateway{
		InternalInterfaces: routesCfg.InternalInterfaces,
		Firewall:           firewallFromConfig(cfg),

		ConnectionIDs: explicitConnectionIDs,
		Connections:   connectionsFromConfig(cfg),
		HashMode:      hashModeFromConfig(cfg),
		Group:         group,
		Members:       make([]wanconfig.Member, 0, len(routesCfg.WANs)),
	}
	for _, wan := range routesCfg.WANs {
		member, err := memberFromWAN(cfg, wan, probed[wan.Key()])
		if err != nil {
			return none, false, err
		}

		gateway.Members = append(gateway.Members, member)
	}

	return gateway, true, nil
}

func memberFromWAN(
	cfg *config.Config,
	wan wanroutes.WAN,
	probed bool,
) (wanconfig.Member, error) {
	var none wanconfig.Member
	probe, err := probeSettings(cfg, wan.Key())
	if err != nil {
		return none, err
	}

	member := wanconfig.Member{
		SelectionEnabled: wan.SelectionEnabled,
		Name:             wan.Key(),
		ProviderName:     wan.Name,
		Iface:            wan.Iface,
		Tier:             wan.Tier,
		Weight:           clampUint16(wan.Weight),
		ProbePolicy:      "",
		TranslationV4:    translationV4FromConfig(cfg, wan.Key()),
		TranslationV6:    translationV6FromConfig(cfg, wan.Key()),
		TranslationIDV4:  wanconfig.TranslationInstanceID(wan.Key(), "ipv4"),
		TranslationIDV6:  wanconfig.TranslationInstanceID(wan.Key(), "ipv6"),
		TableID:          clampUint32(wan.TableID),
		FwMark:           wan.FwMark,
		FwMarkPrio:       clampUint32(wan.FwMarkPrio),
		FromPrio:         clampUint32(wan.FromPrio),
		V4Source:         wan.V4Source,
		ForcedDSCP:       forcedDSCPFromConfig(cfg, wan.Key()),
		Health:           probe,
		LinkFiles:        linkFilesFromConfig(cfg, wan.Key()),
		BGPSessions:      bgpSessionsFromConfig(cfg, wan.Key()),
	}
	if probed {
		// Health settings use the same key as the WAN member.
		member.ProbePolicy = wan.Key()
	}

	return member, nil
}

func bgpSessionsFromConfig(cfg *config.Config, name string) []config.BGPSession {
	if cfg == nil {
		return nil
	}

	return cfg.Daemon.WAN[name].BGPSessions
}

// Omit unavailable group fields from the running datastore.
func groupSettings(
	cfg *config.Config,
	routesCfg wanroutes.Config,
	configs controller.ModuleConfigSet,
) (wanconfig.GroupSettings, error) {
	var none wanconfig.GroupSettings

	group := wanconfig.GroupSettings{
		ReservedTables:     reservedTablesFromConfig(cfg),
		InternalNetworksV4: nil,
		ProbeTimeoutMillis: 0,
	}
	for _, network := range routesCfg.InternalNetworksV4 {
		prefix, err := parseGroupPrefix("internal IPv4 network", network)
		if err != nil {
			return none, err
		}

		group.InternalNetworksV4 = append(group.InternalNetworksV4, prefix)
	}

	if healthCfg, isHealth := configs["health"].(health.Config); isHealth {
		group.ProbeTimeoutMillis = clampUint32(int(healthCfg.Timeout / time.Millisecond))
	}

	return group, nil
}

// An empty prefix leaves the leaf unset. Invalid input returns an error.
func parseGroupPrefix(what string, value string) (netip.Prefix, error) {
	if value == "" {
		return netip.Prefix{}, nil
	}

	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		slog.Warn("wanconfig: group prefix unparsable", "leaf", what, "value", value, "err", err)

		return netip.Prefix{}, fmt.Errorf("wanconfig: %s %q: %w", what, value, err)
	}

	return prefix, nil
}

// Copy table reservations from the validated network configuration.
func reservedTablesFromConfig(cfg *config.Config) []uint32 {
	if cfg == nil {
		return nil
	}

	tables := make([]uint32, 0, len(cfg.Daemon.ReservedTables))
	for _, table := range cfg.Daemon.ReservedTables {
		tables = append(tables, clampUint32(table))
	}

	return tables
}

func forcedDSCPFromConfig(cfg *config.Config, name string) uint8 {
	if cfg == nil {
		return 0
	}

	return clampUint8(cfg.Daemon.WAN[name].ForcedDSCP)
}

func translationV4FromConfig(cfg *config.Config, name string) *config.IPv4Translation {
	if cfg == nil {
		return nil
	}

	return cfg.Daemon.WAN[name].TranslationV4
}

func translationV6FromConfig(cfg *config.Config, name string) *config.IPv6Translation {
	if cfg == nil {
		return nil
	}

	return cfg.Daemon.WAN[name].TranslationV6
}

// Read link file ownership from the loaded network configuration.
func linkFilesFromConfig(cfg *config.Config, name string) string {
	if cfg == nil {
		return ""
	}

	return cfg.Daemon.WAN[name].LinkFiles
}

func connectionsFromConfig(cfg *config.Config) []interfaceintent.Connection {
	if cfg == nil {
		return nil
	}

	return cfg.Daemon.Connections
}

func probeSettings(cfg *config.Config, name string) (*wanconfig.ProbeSettings, error) {
	if cfg == nil || cfg.Daemon.Modules.Health == nil {
		return nil, nil
	}

	section, present := cfg.Daemon.Modules.Health.WAN[name]
	if !present {
		return nil, nil
	}

	fieldPrefix := "network.json wan " + name + " health"
	targetsV4, err := parseAddrList(section.TargetsV4, fieldPrefix+"/targets-v4")
	if err != nil {
		return nil, err
	}

	targetsV6, err := parseAddrList(section.TargetsV6, fieldPrefix+"/targets-v6")
	if err != nil {
		return nil, err
	}

	probe := &wanconfig.ProbeSettings{
		Enabled:              section.Enabled,
		PingCount:            uint8Setting(section.PingCount),
		SuccessThreshold:     uint8Setting(section.SuccessThreshold),
		FailureThreshold:     uint8Setting(section.FailureThreshold),
		RecoveryThreshold:    uint8Setting(section.RecoveryThreshold),
		CheckIntervalSeconds: uint32Setting(section.CheckIntervalSeconds),
		TargetsV4:            targetsV4,
		TargetsV6:            targetsV6,
		HTTPURLs:             append([]string(nil), section.HTTPURLs...),
		RequiredInterfaces:   append([]string(nil), section.RequiredInterfaces...),
	}

	return probe, nil
}

func parseAddrList(values []string, fieldName string) ([]netip.Addr, error) {
	result, err := config.ParseAddrList(values, fieldName)
	if err != nil {
		slog.Warn("Published probe target configuration failed.", "field", fieldName, "err", err)

		return nil, fmt.Errorf("configuring published probe targets: %w", err)
	}

	return result, nil
}

func uint8Setting(setting *int) *uint8 {
	if setting == nil {
		return nil
	}

	return new(clampUint8(*setting))
}

func uint32Setting(setting *int) *uint32 {
	if setting == nil {
		return nil
	}

	return new(clampUint32(*setting))
}

func hashModeFromConfig(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}

	return cfg.Daemon.HashMode
}

func firewallFromConfig(cfg *config.Config) firewall.Config {
	if cfg == nil {
		var empty firewall.Config

		return empty
	}

	return cfg.Daemon.Firewall
}
