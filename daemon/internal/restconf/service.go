// Package restconf publishes validated WAN configuration and live operational
// state to sysrepo for RESTCONF readers.
package restconf

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
	"goodkind.io/mwan/daemon/internal/health"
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

// New builds a RESTCONF publisher Service backed
// by store and an optional BGP peer reader.
//
// Callstack: start > daemon > [restconf]
//
// Called by:
//
//	RestconfService Start (service.go)
//
// Calls:
//   - none (returns Service struct)
//
// What it does:
//  1. Stores the logger, shared wanstate store,
//     and BGP peer reader without connecting to
//     sysrepo yet.
//
// Example:
//
//	Startup creates one Service; sysrepo opens
//	only when [wanconfig] publish = true.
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

// Start publishes gateway config and live state
// to sysrepo when publishing is enabled.
//
// Callstack: start > daemon > [restconf] > sysrepo
//
// Called by:
//
//	RestconfService Start, Reload (service.go)
//
// Calls:
//   - surface.Close (in service.go)
//   - StartSurface (service.go)
//
// What it does:
//  1. Closes any active Surface before starting
//     a replacement.
//  2. Launches a fresh sysrepo publication
//     surface from cfg and moduleConfigs.
//
// Example:
//
//	With [wanconfig] publish = true, Start opens
//	sysrepo and registers operational providers.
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

// Stop shuts down active sysrepo publication and
// removes the state observer.
//
// Callstack: stop > services > [restconf]
//
// Called by:
//
//	RestconfService Stop (service.go)
//
// Calls:
//   - surface.Close (in service.go)
//
// What it does:
//  1. Clears s.surface under the mutex.
//  2. Closes the active Surface if present.
//
// Example:
//
//	SIGTERM calls Stop and blocks until sysrepo
//	callbacks and observers finish closing.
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

// Close stops sysrepo publication and removes
// the registered wanstate observer.
//
// Callstack: stop > restconf > [surface close]
//
// Called by:
//
//	Service.Start, Service.Stop (service.go)
//
// Calls:
//   - stop cancel function, unobserve closure
//
// What it does:
//  1. Cancels the surface context and waits for
//     its goroutine to exit.
//  2. Unregisters the wanstate observer.
//
// Example:
//
//	Active sysrepo publication cancels cleanly
//	and detaches its wanstate observer.
func (s *Surface) Close() {
	if s.stop != nil {
		s.stop()
		<-s.done
	}

	if s.unobserve != nil {
		s.unobserve()
	}
}

// StartSurface starts one sysrepo publication
// goroutine when cfg.Wanconfig.Publish is true.
//
// Callstack: start > restconf > [surface] > sysrepo
//
// Called by:
//
//	Service.Start (service.go)
//
// Calls:
//   - GatewayFromModuleConfigs (service.go)
//   - NewSurfaceNotifier (notifications.go)
//   - store.Observe (in wanstate)
//   - Surface.initialize (service.go, goroutine)
//
// What it does:
//  1. Returns nil when publishing is disabled or
//     nothing exists to publish.
//  2. Projects the gateway tree and registers a
//     wanstate observer when WAN config exists.
//  3. Launches initialize in a panic-guarded
//     goroutine to publish to sysrepo.
//
// Example:
//
//	On SIGHUP, Service.Start closes the old
//	Surface and calls StartSurface with new data.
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

// ReplaceConfig writes items into the sysrepo
// running datastore in one transaction.
//
// Callstack: restconf > surface > [replace]
//
// Called by:
//
//	wanconfig.Publish (in wanconfig)
//
// Calls:
//   - Pub.ReplaceItems (in yangpub)
//
// What it does:
//  1. Converts wanconfig items into yangpub
//     items.
//  2. Replaces all ownedPaths in the running
//     datastore.
//
// Example:
//
//	Publishing a WAN gateway replaces interface
//	paths in one sysrepo running transaction.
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

// GatewayFromModuleConfigs projects WAN module
// settings into a sysrepo wanconfig.Gateway.
//
// Callstack: restconf > surface > [project]
//
// Called by:
//
//	StartSurface (service.go)
//
// Calls:
//   - groupSettings (service.go)
//   - memberFromWAN (service.go)
//   - ovsGatewayFromModuleConfigs (service.go)
//
// What it does:
//  1. Projects kernel WAN gateways when
//     wan.routes has configured WANs.
//  2. Projects OVS gateways when the ovs module
//     config or OVSDataplane flag is present.
//  3. Returns false when neither dataplane has
//     WAN config to publish.
//
// Example:
//
//	Projecting an OVS gateway config without
//	wan.routes still returns a Gateway so
//	sysrepo publishes live state and card
//	metrics.
func GatewayFromModuleConfigs(
	cfg *config.Config,
	configs controller.ModuleConfigSet,
) (wanconfig.Gateway, bool, error) {
	var none wanconfig.Gateway

	routesCfg, isRoutes := configs["wan.routes"].(wanroutes.Config)
	if !isRoutes || len(routesCfg.WANs) == 0 {
		if hasOVSModuleConfig(cfg, configs) {
			return ovsGatewayFromModuleConfigs(cfg, configs)
		}

		return none, false, nil
	}

	group, err := groupSettings(cfg, routesCfg, configs)
	if err != nil {
		return none, false, err
	}

	probed := probedWANKeys(configs)

	var explicitConnectionIDs map[string]connectionid.ID
	if cfg != nil {
		explicitConnectionIDs = cfg.Daemon.ExplicitConnectionIDs
	}

	gateway := wanconfig.Gateway{
		OVSDataplane:       false,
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

func hasOVSModuleConfig(cfg *config.Config, configs controller.ModuleConfigSet) bool {
	if _, hasOVS := configs["ovs"]; hasOVS {
		return true
	}

	return cfg != nil && cfg.Daemon.OVSDataplane
}

func probedWANKeys(configs controller.ModuleConfigSet) map[string]bool {
	probed := map[string]bool{}
	if healthCfg, isHealth := configs["health"].(health.Config); isHealth {
		for _, wan := range healthCfg.WANs {
			probed[wan.Key()] = true
		}
	}

	return probed
}

func ovsGatewayFromModuleConfigs(
	cfg *config.Config,
	configs controller.ModuleConfigSet,
) (wanconfig.Gateway, bool, error) {
	var none wanconfig.Gateway

	group, err := groupSettings(
		cfg,
		wanroutes.Config{
			InternalInterfaces: nil,
			InternalNetworksV4: nil,
			WANs:               nil,
		},
		configs,
	)
	if err != nil {
		return none, false, err
	}

	probed := probedWANKeys(configs)

	var explicitConnectionIDs map[string]connectionid.ID
	if cfg != nil {
		explicitConnectionIDs = cfg.Daemon.ExplicitConnectionIDs
	}

	connections := connectionsFromConfig(cfg)
	internalIfaces := internalInterfacesFromConnections(connections)

	gateway := wanconfig.Gateway{
		OVSDataplane:       true,
		InternalInterfaces: internalIfaces,
		Firewall:           firewallFromConfig(cfg),
		ConnectionIDs:      explicitConnectionIDs,
		Connections:        connections,
		HashMode:           hashModeFromConfig(cfg),
		Group:              group,
		Members:            nil,
	}

	if cfg != nil && len(cfg.Daemon.WAN) > 0 {
		names := make([]string, 0, len(cfg.Daemon.WAN))
		for name := range cfg.Daemon.WAN {
			names = append(names, name)
		}

		sort.Strings(names)

		gateway.Members = make([]wanconfig.Member, 0, len(names))
		for _, name := range names {
			entry := cfg.Daemon.WAN[name]
			providerName := entry.ProviderName
			if providerName == "" {
				providerName = name
			}

			probe, err := probeSettings(cfg, name)
			if err != nil {
				return none, false, err
			}

			member := wanconfig.Member{
				SelectionEnabled: entry.SelectionEnabled,
				Name:             name,
				ProviderName:     providerName,
				Iface:            entry.Iface,
				Tier:             entry.Tier,
				Weight:           clampUint16(entry.Weight),
				ProbePolicy:      "",
				TranslationV4:    entry.TranslationV4,
				TranslationV6:    entry.TranslationV6,
				TranslationIDV4:  wanconfig.TranslationInstanceID(name, "ipv4"),
				TranslationIDV6:  wanconfig.TranslationInstanceID(name, "ipv6"),
				TableID:          0,
				FwMark:           0,
				FwMarkPrio:       0,
				FromPrio:         0,
				V4Source:         "",
				ForcedDSCP:       0,
				Health:           probe,
				BGPSessions:      entry.BGPSessions,
			}
			if probed[name] {
				member.ProbePolicy = name
			}

			gateway.Members = append(gateway.Members, member)
		}
	}

	return gateway, true, nil
}

func internalInterfacesFromConnections(connections []interfaceintent.Connection) []string {
	var internal []string

	for _, connection := range connections {
		if connection.Roles&interfaceintent.RoleInternal != 0 {
			internal = append(internal, connection.Name)
		}
	}

	return internal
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
