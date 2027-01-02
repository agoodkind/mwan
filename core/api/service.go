package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
)

const (
	defaultPingCount          = 2
	defaultPingTimeoutSeconds = 3
	pingTimeout               = 30 * time.Second
)

var (
	// ErrInvalidArgument reports a rejected caller input.
	ErrInvalidArgument = errors.New("invalid argument")
	// ErrUnavailable reports an unconfigured or disabled subsystem.
	ErrUnavailable = errors.New("unavailable")
)

// Dependencies wires optional runtime ports into Service. Nil ports disable
// the corresponding feature.
type Dependencies struct {
	Status             StatusReader
	BGP                BGPController
	Metrics            MetricsReader
	Rules              RuleInspector
	Pinger             Pinger
	SystemInfo         SystemInfoReader
	ConfigManifest     ConfigManifestReader
	Units              UnitStatusReader
	Role               string
	AnnounceIPv4       bool
	AnnounceIPv6       bool
	RequireAllFamilies bool
	Now                func() time.Time
}

// Service implements the twelve MwanDaemon application handlers.
type Service struct {
	log                *slog.Logger
	status             StatusReader
	bgp                BGPController
	metrics            MetricsReader
	rules              RuleInspector
	pinger             Pinger
	sysInfo            SystemInfoReader
	configManifest     ConfigManifestReader
	units              UnitStatusReader
	role               string
	announceIPv4       bool
	announceIPv6       bool
	requireAllFamilies bool
	now                func() time.Time

	forwardingMu   sync.Mutex
	manualWithdraw bool
	hasForwarding  bool
	lastForwarding forwarding.FamilyStatus
}

// NewService constructs a Service from dependencies.
//
// Callstack: daemon > api > [NewService]
//
// What it does:
//  1. NewService stores collaborators and initializes
//     the service logger and clock defaults.
//
// Example role value:
//
//	"gateway"
func NewService(log *slog.Logger, deps Dependencies) *Service {
	if log == nil {
		log = slog.Default()
	}

	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		log:                log,
		status:             deps.Status,
		bgp:                deps.BGP,
		metrics:            deps.Metrics,
		rules:              deps.Rules,
		pinger:             deps.Pinger,
		sysInfo:            deps.SystemInfo,
		configManifest:     deps.ConfigManifest,
		units:              deps.Units,
		role:               deps.Role,
		announceIPv4:       deps.AnnounceIPv4,
		announceIPv6:       deps.AnnounceIPv6,
		requireAllFamilies: deps.RequireAllFamilies,
		now:                nowFn,
		forwardingMu:       sync.Mutex{},
		manualWithdraw:     false,
		hasForwarding:      false,
		lastForwarding: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}
}

// UpdateForwardingStatus caches forwarding readiness
// and reconciles BGP default-route announcements.
//
// Callstack: forwarding > runtime > [api]
//
// Called by:
//
//	runtime forwarding callback (service.go)
//
// Calls:
//   - BGPControl.ReconcileForwarding (in adapter)
//
// What it does:
//  1. Stores the latest forwarding status and marks
//     it observed for status queries.
//  2. Reconciles BGP announcements unless manual
//     withdrawal is active or BGP is absent.
//
// Example:
//
//	When IPv6 forwarding transitions up, the API
//	service updates BGP announcements immediately.
func (s *Service) UpdateForwardingStatus(ctx context.Context, status forwarding.FamilyStatus) {
	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()

	s.lastForwarding = status
	s.hasForwarding = true
	if s.bgp == nil || s.manualWithdraw {
		return
	}

	if err := s.bgp.ReconcileForwarding(ctx, status.IPv4, status.IPv6); err != nil {
		s.log.ErrorContext(ctx, "reconcile BGP forwarding announcements failed", "error", err)
	}
}

// GetHealth returns WAN reachability, forwarding readiness, failed units, and
// BGP summary flags.
//
// Callstack: rpc > api > [GetHealth]
//
// What it does:
//  1. Reads the latest WAN state snapshot and builds
//     a summary health report for callers.
//
// Example report:
//
//	HealthReport{Status: "ok", ForwardingV4: "up"}
func (s *Service) GetHealth(ctx context.Context) HealthReport {
	snapshot, hasSnapshot := s.snapshot()
	var snapPtr *wanstate.Snapshot
	if hasSnapshot {
		snapPtr = &snapshot
	}

	return s.buildHealthReport(ctx, snapPtr)
}

// Ping runs a bounded echo probe against req.Target.
//
// Callstack: rpc > api > [Ping]
//
// What it does:
//  1. Ping validates req.Target, applies defaults,
//     and delegates probe execution to the pinger port.
//
// Example request:
//
//	PingRequest{Target: "192.0.2.1", Count: 3}
func (s *Service) Ping(ctx context.Context, req PingRequest) (PingResult, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return PingResult{}, fmt.Errorf("%w: target is required", ErrInvalidArgument)
	}

	if s.pinger == nil {
		return PingResult{}, fmt.Errorf("%w: ping not configured", ErrUnavailable)
	}

	count := req.Count
	if count <= 0 {
		count = defaultPingCount
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultPingTimeoutSeconds * time.Second
	}

	runCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()

	result, err := s.pinger.Ping(
		runCtx,
		PingRequest{
			Target:        target,
			Count:         count,
			Timeout:       timeout,
			BindInterface: strings.TrimSpace(req.BindInterface),
		},
	)
	if err != nil {
		s.log.ErrorContext(ctx, "ping failed", "target", target, "error", err)

		return PingResult{}, fmt.Errorf("ping: %w", err)
	}

	result.Success = result.PacketsReceived > 0

	return result, nil
}

// GetConfigState returns the config hash, manifest, and loaded network hash.
//
// Callstack: rpc > api > [GetConfigState]
//
// What it does:
//  1. GetConfigState reads the active manifest state
//     and fills LastChangeEpoch when zero.
//
// Example state:
//
//	ConfigState{ConfigHash: "abc123"}
func (s *Service) GetConfigState(ctx context.Context) ConfigState {
	if s.configManifest == nil {
		return ConfigState{
			ConfigHash:        "",
			ConfigManifest:    "",
			LoadedNetworkHash: "",
			LastChangeEpoch:   s.now().Unix(),
		}
	}

	state := s.configManifest.ReadConfigState(ctx)
	if state.LastChangeEpoch == 0 {
		state.LastChangeEpoch = s.now().Unix()
	}

	return state
}

// GetSystemInfo reads host resource usage and component versions.
//
// Callstack: rpc > api > [GetSystemInfo]
//
// What it does:
//  1. GetSystemInfo delegates host metric collection
//     to the configured SystemInfoReader port.
//
// Example result:
//
//	SystemInfo{Hostname: "gw-1"}
func (s *Service) GetSystemInfo(ctx context.Context) (SystemInfo, error) {
	if s.sysInfo == nil {
		return SystemInfo{}, fmt.Errorf("%w: system info reader not configured", ErrUnavailable)
	}

	info, err := s.sysInfo.ReadSystemInfo(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "read system info failed", "error", err)

		return SystemInfo{}, fmt.Errorf("system info: %w", err)
	}

	return info, nil
}

// GetBGPStatus returns route announcement flags and per-peer BGP state.
//
// Callstack: rpc > api > [GetBGPStatus]
//
// What it does:
//  1. GetBGPStatus queries the BGP controller and
//     projects peer states into BGPStatusReport.
//
// Example report:
//
//	BGPStatusReport{Configured: true}
func (s *Service) GetBGPStatus(ctx context.Context) (BGPStatusReport, error) {
	if s.bgp == nil {
		return BGPStatusReport{}, fmt.Errorf("%w: BGP not enabled", ErrUnavailable)
	}

	return s.buildBGPStatus(ctx), nil
}

// AnnounceRoutes clears manual withdrawal and originates default routes when
// forwarding readiness permits.
//
// Callstack: rpc > api > [AnnounceRoutes]
//
// What it does:
//  1. AnnounceRoutes clears the manual withdraw flag
//     and asks the BGP controller to announce defaults.
//
// Example result:
//
//	RouteChangeResult{Success: true}
func (s *Service) AnnounceRoutes(ctx context.Context) (RouteChangeResult, error) {
	if s.bgp == nil {
		return RouteChangeResult{}, fmt.Errorf("%w: BGP not enabled", ErrUnavailable)
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()

	gating := (s.announceIPv4 || s.announceIPv6) && (s.status != nil || s.hasForwarding)
	if gating {
		fwdStatus := s.currentForwardingLocked()
		ipv4Ready := fwdStatus.IPv4 == forwarding.StatusUp
		ipv6Ready := fwdStatus.IPv6 == forwarding.StatusUp
		if s.requireAllFamilies &&
			((s.announceIPv4 && !ipv4Ready) || (s.announceIPv6 && !ipv6Ready)) {
			return RouteChangeResult{
				Success: false,
				Error:   "primary forwarding is not ready",
			}, nil
		}

		anyReady := (s.announceIPv4 && ipv4Ready) || (s.announceIPv6 && ipv6Ready)
		if !s.requireAllFamilies && !anyReady {
			return RouteChangeResult{
				Success: false,
				Error:   "no announced address families are ready",
			}, nil
		}

		if err := s.bgp.ReconcileForwarding(ctx, fwdStatus.IPv4, fwdStatus.IPv6); err != nil {
			return RouteChangeResult{Success: false, Error: err.Error()}, nil
		}

		s.manualWithdraw = false

		return RouteChangeResult{Success: true, Error: ""}, nil
	}

	if err := s.bgp.AnnounceDefault(); err != nil {
		return RouteChangeResult{Success: false, Error: err.Error()}, nil
	}

	s.manualWithdraw = false

	return RouteChangeResult{Success: true, Error: ""}, nil
}

// WithdrawRoutes latches manual withdrawal and withdraws default routes.
//
// Callstack: rpc > api > [WithdrawRoutes]
//
// What it does:
//  1. WithdrawRoutes latches manual withdrawal and
//     asks the BGP controller to withdraw defaults.
//
// Example result:
//
//	RouteChangeResult{Success: true}
func (s *Service) WithdrawRoutes(_ context.Context) (RouteChangeResult, error) {
	if s.bgp == nil {
		return RouteChangeResult{}, fmt.Errorf("%w: BGP not enabled", ErrUnavailable)
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()
	s.manualWithdraw = true

	if err := s.bgp.WithdrawDefault(); err != nil {
		return RouteChangeResult{Success: false, Error: err.Error()}, nil
	}

	return RouteChangeResult{Success: true, Error: ""}, nil
}

// GetForwardingStatus returns current IPv4 and IPv6 forwarding readiness.
//
// Callstack: rpc > api > [GetForwardingStatus]
//
// What it does:
//  1. GetForwardingStatus returns the latest IPv4
//     and IPv6 forwarding statuses under lock.
//
// Example status:
//
//	forwarding.FamilyStatus{IPv4: "up", IPv6: "up"}
func (s *Service) GetForwardingStatus(_ context.Context) forwarding.FamilyStatus {
	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()

	return s.currentForwardingLocked()
}

// GetStatus returns role, dataplane, forwarding, health, provider, and BGP
// state.
//
// Callstack: rpc > api > [GetStatus]
//
// What it does:
//  1. GetStatus combines role, dataplane name, health,
//     provider states, and BGP status into one report.
//
// Example report:
//
//	StatusReport{Role: "gateway", Dataplane: "ovs"}
func (s *Service) GetStatus(ctx context.Context) StatusReport {
	snapshot, hasSnapshot := s.snapshot()
	var snapPtr *wanstate.Snapshot
	if hasSnapshot {
		snapPtr = &snapshot
	}

	dataplaneName := ""
	if s.status != nil {
		dataplaneName = s.status.DataplaneName()
	}

	report := StatusReport{
		Role:       s.role,
		Dataplane:  dataplaneName,
		Forwarding: s.GetForwardingStatus(ctx),
		Health:     s.buildHealthReport(ctx, snapPtr),
		Providers:  nil,
		BGP:        nil,
	}
	if snapPtr != nil {
		report.Providers = buildProviderStatuses(snapPtr)
	}

	if s.bgp != nil {
		bgpReport := s.buildBGPStatus(ctx)
		report.BGP = &bgpReport
	}

	return report
}

// GetOVSRules returns the active OVS bridge and OpenFlow rules when a
// RuleInspector is configured.
//
// Callstack: rpc > api > [GetOVSRules]
//
// What it does:
//  1. GetOVSRules queries the RuleInspector port and
//     returns an empty report when unconfigured.
//
// Example report:
//
//	OVSRulesReport{Configured: true, Bridge: "br-wan"}
func (s *Service) GetOVSRules(ctx context.Context) (OVSRulesReport, error) {
	if s.rules == nil {
		return OVSRulesReport{Configured: false, Bridge: "", Rules: nil}, nil
	}

	configured, bridge, rules, err := s.rules.ReadRules(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "read OVS rules", "error", err)

		return OVSRulesReport{}, fmt.Errorf("read OVS rules: %w", err)
	}

	if !configured {
		return OVSRulesReport{Configured: false, Bridge: "", Rules: nil}, nil
	}

	return OVSRulesReport{
		Configured: true,
		Bridge:     bridge,
		Rules:      rules,
	}, nil
}

// GetCardMetrics returns the latest card-metrics snapshot and encoded JSON.
//
// Callstack: rpc > api > [GetCardMetrics]
//
// What it does:
//  1. GetCardMetrics reads card metrics from the
//     configured CardMetricsReader port.
//
// Example report:
//
//	CardMetricsReport{Available: true}
func (s *Service) GetCardMetrics(ctx context.Context) (CardMetricsReport, error) {
	configured := s.metrics != nil && s.metrics.CardMetricsConfigured()
	var snap *cardmetrics.Snapshot
	if s.metrics != nil {
		snap = s.metrics.CardMetricsSnapshot()
	}

	if snap == nil {
		if snapshot, has := s.snapshot(); has {
			snap = snapshot.CardMetrics
		}
	}

	if snap != nil {
		configured = true
	}

	if !configured {
		return CardMetricsReport{
			Configured:   false,
			Available:    false,
			Snapshot:     nil,
			SnapshotJSON: "",
		}, nil
	}

	if snap == nil {
		return CardMetricsReport{
			Configured:   true,
			Available:    false,
			Snapshot:     nil,
			SnapshotJSON: "",
		}, nil
	}

	encoded, err := json.Marshal(snap)
	if err != nil {
		s.log.ErrorContext(ctx, "marshal card metrics snapshot", "error", err)

		return CardMetricsReport{}, fmt.Errorf("encode card metrics: %w", err)
	}

	return CardMetricsReport{
		Configured:   true,
		Available:    true,
		Snapshot:     snap,
		SnapshotJSON: string(encoded),
	}, nil
}

// WatchEvents subscribes to live wanstate events and returns the stream and
// an unsubscribe function.
//
// Callstack: rpc > api > [WatchEvents]
//
// What it does:
//  1. WatchEvents opens a subscription against the
//     WAN state store for streaming RPC callers.
//
// Example stream count:
//
//	1
func (s *Service) WatchEvents() (EventStream, func()) {
	if s.status == nil {
		return nil, func() {}
	}

	return s.status.SubscribeEvents()
}

func (s *Service) snapshot() (wanstate.Snapshot, bool) {
	if s.status == nil {
		return wanstate.New().Snapshot(), false
	}

	return s.status.Snapshot()
}

func (s *Service) currentForwardingLocked() forwarding.FamilyStatus {
	if s.status != nil {
		return s.status.ForwardingStatus()
	}

	if !s.hasForwarding {
		return forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		}
	}

	return s.lastForwarding
}

func (s *Service) buildHealthReport(
	ctx context.Context,
	snapshot *wanstate.Snapshot,
) HealthReport {
	var report HealthReport
	var anyV4Reachable, anyV6Reachable bool

	if snapshot != nil {
		for _, name := range collectMemberNames(snapshot) {
			conn, hasConn := snapshot.Connections[name]
			health, hasHealth := snapshot.Health[name]
			routing, hasRouting := snapshot.Routing[name]

			ifaceName := resolveInterfaceName(name, conn, hasConn)
			v4Reachable := memberFamilyHealthy(health, hasHealth, true) ||
				(!hasHealth && routing.V4Ready)
			v6Reachable := memberFamilyHealthy(health, hasHealth, false) ||
				(!hasHealth && routing.V6Ready)
			linkUp := resolveLinkUp(conn, hasConn, health, hasHealth, routing, hasRouting)

			if v4Reachable || routing.V4Ready {
				anyV4Reachable = true
			}

			if v6Reachable || routing.V6Ready {
				anyV6Reachable = true
			}

			report.WANInterfaces = append(
				report.WANInterfaces,
				WANStatus{
					Name:          ifaceName,
					LinkUp:        linkUp,
					IPv4Reachable: v4Reachable,
					IPv6Reachable: v6Reachable,
				},
			)
		}
	}

	fwd := s.GetForwardingStatus(ctx)
	switch fwd.IPv4 {
	case forwarding.StatusUp:
		report.IPv4OK = true
	case forwarding.StatusDown:
		report.IPv4OK = false
	case forwarding.StatusUnknown:
		report.IPv4OK = anyV4Reachable
	}

	switch fwd.IPv6 {
	case forwarding.StatusUp:
		report.IPv6OK = true
	case forwarding.StatusDown:
		report.IPv6OK = false
	case forwarding.StatusUnknown:
		report.IPv6OK = anyV6Reachable
	}

	if s.units != nil {
		failed, err := s.units.FailedUnits(ctx)
		if err != nil {
			s.log.WarnContext(ctx, "read failed systemd units", "error", err)
		} else {
			report.FailedUnits = failed
		}
	}

	if s.bgp != nil {
		st := s.bgp.Status(ctx)
		report.BGPAnnouncing = st.Announcing
		report.BGPAllEstablished = s.bgp.IsEstablished(ctx)
	}

	return report
}

func (s *Service) buildBGPStatus(ctx context.Context) BGPStatusReport {
	bgpStatus := s.bgp.Status(ctx)

	return BGPStatusReport{
		Announcing:     bgpStatus.Announcing,
		AnnouncingIPv4: bgpStatus.AnnouncingV4,
		AnnouncingIPv6: bgpStatus.AnnouncingV6,
		AllEstablished: s.bgp.IsEstablished(ctx),
		Peers:          append([]BGPPeerStatus(nil), bgpStatus.Peers...),
	}
}

func collectMemberNames(snapshot *wanstate.Snapshot) []string {
	seen := make(map[string]struct{})

	for name := range snapshot.Connections {
		seen[name] = struct{}{}
	}

	for name := range snapshot.Health {
		seen[name] = struct{}{}
	}

	for name := range snapshot.Routing {
		seen[name] = struct{}{}
	}

	for name := range snapshot.Translation {
		seen[name] = struct{}{}
	}

	for name := range snapshot.NPTPolicies {
		seen[name] = struct{}{}
	}

	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}

	sort.Strings(names)

	return names
}

func resolveInterfaceName(name string, conn wanstate.ConnectionState, hasConn bool) string {
	if hasConn {
		if conn.ActualName != "" {
			return conn.ActualName
		}

		if conn.ConfiguredName != "" {
			return conn.ConfiguredName
		}
	}

	return name
}

func resolveLinkUp(
	conn wanstate.ConnectionState,
	hasConn bool,
	health wanstate.MemberHealth,
	hasHealth bool,
	routing wanstate.MemberRouting,
	hasRouting bool,
) bool {
	if hasConn {
		return conn.LinkState == "up"
	}

	if hasRouting && (routing.V4Ready || routing.V6Ready) {
		return true
	}

	if hasHealth {
		return health.Verdict == wanstate.HealthHealthy ||
			health.V4 == wanstate.ProbePass ||
			health.V6 == wanstate.ProbePass
	}

	return false
}

func memberFamilyHealthy(health wanstate.MemberHealth, hasHealth bool, ipv4 bool) bool {
	if !hasHealth {
		return false
	}

	familyVerdict := health.V6Verdict
	familyProbe := health.V6
	if ipv4 {
		familyVerdict = health.V4Verdict
		familyProbe = health.V4
	}

	if familyVerdict != "" && familyVerdict != wanstate.HealthUnknown {
		return familyVerdict == wanstate.HealthHealthy
	}

	if familyProbe != "" && familyProbe != wanstate.ProbeNone {
		return familyProbe == wanstate.ProbePass
	}

	return false
}

func buildProviderStatuses(snapshot *wanstate.Snapshot) []ProviderStatus {
	names := collectMemberNames(snapshot)
	providers := make([]ProviderStatus, 0, len(names))

	for _, name := range names {
		conn, hasConn := snapshot.Connections[name]
		health, hasHealth := snapshot.Health[name]
		routing, hasRouting := snapshot.Routing[name]

		ifaceName := ""
		if hasConn {
			ifaceName = conn.ActualName
			if ifaceName == "" {
				ifaceName = conn.ConfiguredName
			}
		}

		var delegatedPrefix string
		if tr, ok := snapshot.Translation[name]; ok && tr.V6.ExternalPrefix.IsValid() {
			delegatedPrefix = tr.V6.ExternalPrefix.String()
		} else if pair, ok := snapshot.NPTPolicies[name]; ok && pair.External.IsValid() {
			delegatedPrefix = pair.External.String()
		}

		providers = append(
			providers,
			ProviderStatus{
				Name:          name,
				InterfaceName: ifaceName,
				Tier:          0,
				Weight:        0,
				LinkUp: resolveLinkUp(
					conn,
					hasConn,
					health,
					hasHealth,
					routing,
					hasRouting,
				),
				IPv4Healthy:     memberFamilyHealthy(health, hasHealth, true),
				IPv6Healthy:     memberFamilyHealthy(health, hasHealth, false),
				IPv4Eligible:    hasRouting && routing.V4Ready,
				IPv6Eligible:    hasRouting && routing.V6Ready,
				DelegatedPrefix: delegatedPrefix,
			},
		)
	}

	return providers
}
