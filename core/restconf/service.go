// Package restconf projects validated WAN configuration and live operational
// state for RESTCONF publication behind the DatastorePublisher interface.
package restconf

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/firewall"
	"goodkind.io/mwan/core/health"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/kernel/wanroutes"
	"goodkind.io/mwan/core/networkjson"
	"goodkind.io/mwan/core/wanconfig"
	"goodkind.io/mwan/core/wanstate"
)

const wanconfigPublishTimeout = 10 * time.Second

// Service manages the active datastore publication surface across startup,
// reload, and shutdown.
type Service struct {
	log          *slog.Logger
	store        *wanstate.Store
	readBGPPeers BGPPeerReader
	open         DatastoreOpener
	surface      *Surface
	mu           sync.Mutex
}

// New builds a RESTCONF publisher Service backed by store, an optional BGP
// peer reader, and the datastore opener.
//
// Callstack: daemon > restconf > [New]
//
// What it does:
//  1. New stores collaborators and returns an unstarted
//     RESTCONF lifecycle service.
//
// Example service name:
//
//	"restconf"
func New(
	log *slog.Logger,
	store *wanstate.Store,
	readBGPPeers BGPPeerReader,
	open DatastoreOpener,
) *Service {
	return &Service{
		log:          log,
		store:        store,
		readBGPPeers: readBGPPeers,
		open:         open,
		surface:      nil,
		mu:           sync.Mutex{},
	}
}

// Name returns the service identifier for daemon lifecycle logging.
//
// Callstack: daemon > restconf > [Name]
//
// What it does:
//  1. Name supplies the constant module label used in
//     startup and shutdown logs.
//
// Example output:
//
//	"restconf"
func (*Service) Name() string {
	return "restconf"
}

// Start publishes gateway config and live state when publishing is enabled.
//
// Callstack: daemon > restconf > [Start]
//
// What it does:
//  1. Start launches the operational surface and
//     observes WAN state transitions for notifications.
//
// Example module name:
//
//	"restconf"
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

	s.surface = StartSurface(
		ctx,
		s.log,
		cfg,
		moduleConfigs,
		rejections,
		s.store,
		s.readBGPPeers,
		s.open,
	)
}

// Stop shuts down active publication and removes the state observer.
//
// Callstack: daemon > restconf > [Stop]
//
// What it does:
//  1. Stop closes the active publication surface and
//     unregisters the store observer callback.
//
// Example state after stop:
//
//	false
func (s *Service) Stop() {
	s.mu.Lock()
	surface := s.surface
	s.surface = nil
	s.mu.Unlock()

	if surface != nil {
		surface.Close()
	}
}

// Surface owns one running publication goroutine and state observer.
type Surface struct {
	store        *wanstate.Store
	readBGPPeers BGPPeerReader
	open         DatastoreOpener
	log          *slog.Logger
	done         chan struct{}
	stop         context.CancelFunc
	unobserve    func()
}

// Close stops publication and removes the registered
// wanstate observer.
//
// Callstack: stop > runtime > [restconf]
//
// Called by:
//
//	runtime shutdown (service.go)
//
// What it does:
//  1. Cancels the publication context and waits for
//     the background goroutine to exit.
//  2. Unregisters the wanstate observer callback.
//
// Example:
//
//	On daemon stop, Close waits until the active
//	datastore publish pass completes cleanly.
func (s *Surface) Close() {
	if s.stop != nil {
		s.stop()
		<-s.done
	}

	if s.unobserve != nil {
		s.unobserve()
	}
}

// StartSurface starts one publication goroutine when cfg.Wanconfig.Publish is
// true and open is non-nil.
//
// Callstack: daemon > restconf > [StartSurface]
//
// What it does:
//  1. Projects gateway configuration from module
//     configs and starts the operational publisher.
//
// Example disabled result:
//
//	"disabled"
func StartSurface(
	ctx context.Context,
	logger *slog.Logger,
	cfg *config.Config,
	moduleConfigs controller.ModuleConfigSet,
	rejections []networkjson.Rejection,
	store *wanstate.Store,
	readBGPPeers BGPPeerReader,
	open DatastoreOpener,
) *Surface {
	if !cfg.Wanconfig.Publish || open == nil {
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
		open:         open,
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

	pub, err := s.open(s.log)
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
	pub DatastorePublisher,
) {
	if err := registerObservationProvider(ctx, pub, s.store); err != nil {
		s.log.ErrorContext(ctx, "wanconfig: observation provider registration failed", "err", err)

		return
	}

	<-ctx.Done()
}

func (s *Surface) initializePublished(
	ctx context.Context,
	pub DatastorePublisher,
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

func clampUint32(value int) uint32 {
	if value < 0 {
		return 0
	}

	if uint64(value) > uint64(^uint32(0)) {
		return ^uint32(0)
	}

	return uint32(value)
}

// RunningReplacer replaces all owned subtrees in one datastore transaction.
type RunningReplacer struct {
	Pub DatastorePublisher
}

// ReplaceConfig writes items into the running datastore in one transaction.
//
// Callstack: restconf > [ReplaceConfig]
//
// What it does:
//  1. ReplaceConfig clears the existing subtree and
//     stages every item before applying the transaction.
//
// Example root path:
//
//	"/ietf-interfaces:interfaces"
func (r RunningReplacer) ReplaceConfig(
	ctx context.Context,
	ownedPaths []string,
	items []wanconfig.Item,
) error {
	if err := r.Pub.ReplaceItems(ctx, DatastoreRunning, ownedPaths, items); err != nil {
		slog.ErrorContext(
			ctx,
			"wanconfig: datastore replace failed",
			"items",
			len(items),
			"err",
			err,
		)

		return fmt.Errorf("replace running config: %w", err)
	}

	return nil
}

// GatewayFromModuleConfigs projects WAN module settings into a
// wanconfig.Gateway.
//
// Callstack: restconf > [GatewayFromModuleConfigs]
//
// What it does:
//  1. GatewayFromModuleConfigs inspects module configs
//     and returns false when no OVS gateway exists.
//
// Example availability flag:
//
//	true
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
		ConnectionIDs:      explicitConnectionIDs,
		Connections:        connectionsFromConfig(cfg),
		HashMode:           hashModeFromConfig(cfg),
		Group:              group,
		Members:            make([]wanconfig.Member, 0, len(routesCfg.WANs)),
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
