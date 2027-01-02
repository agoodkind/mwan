package api

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"goodkind.io/gklog/correlation"
	"goodkind.io/mwan/core/configmanifest"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	"goodkind.io/mwan/daemon/internal/sysinfo"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	rpcAttrCapacity   = 4
	pingTimeout       = 30 * time.Second
	bytesPerKiB       = 1024
	loadAvgFieldCount = 3
)

var (
	errUnexpectedUptimeFormat  = errors.New("unexpected /proc/uptime format")
	errUnexpectedLoadAvgFormat = errors.New("unexpected /proc/loadavg format")
	errParseMemTotal           = errors.New("parse MemTotal")
	errParseMemAvailable       = errors.New("parse MemAvailable")
	errMissingMeminfoFields    = errors.New("meminfo missing MemTotal or MemAvailable")
	errStatfsOverflow          = errors.New("statfs disk byte count overflows int64")
)

// Server implements the MwanDaemon gRPC service for CLI and operator
// queries against the live daemon state, BGP speaker, and host metrics.
type Server struct {
	mwanv1.UnimplementedMwanDaemonServer

	log                   *slog.Logger
	bgp                   BGPController
	liveState             *wanstate.Store
	forwardingStatus      func() forwarding.FamilyStatus
	dataplane             dataplane.Dataplane
	cardMetricsConfigured func() bool
	loadedNetworkHash     func() string
	role                  string
	configPath            string
	networkPath           string
	ping                  pingFunc
	forwardingMu          sync.Mutex
	announceIPv4          bool
	announceIPv6          bool
	requireAllFamilies    bool
	manualWithdraw        bool
	hasForwarding         bool
	lastForwarding        forwarding.FamilyStatus

	// Overridable filesystem paths so unit tests can inject synthetic host metrics.
	uptimePath     string
	loadAvgPath    string
	meminfoPath    string
	statfsPath     string
	componentProbe sysinfo.ProbePort
}

// NewServer builds the MwanDaemon gRPC server
// with live daemon dependencies.
//
// Callstack: start > daemon > [api] > gRPC
//
// Called by:
//
//	APIService -> buildDaemonAPIServer
//	(service.go)
//
// Calls:
//   - none (returns Server struct)
//
// What it does:
//  1. Stores optional BGP, live state, OVS, and
//     forwarding status hooks; nil disables a
//     subsystem.
//  2. Defaults host metric paths to /proc and /.
//
// Example:
//
//	Startup with role "wan" and BGP enabled
//	returns a Server ready for api.Serve.
func NewServer(log *slog.Logger, deps Dependencies) *Server {
	return &Server{
		UnimplementedMwanDaemonServer: mwanv1.UnimplementedMwanDaemonServer{},
		log:                           log,
		bgp:                           deps.BGP,
		liveState:                     deps.LiveState,
		forwardingStatus:              deps.ForwardingStatus,
		dataplane:                     deps.Dataplane,
		cardMetricsConfigured:         deps.CardMetricsConfigured,
		loadedNetworkHash:             deps.LoadedNetworkHash,
		role:                          deps.Role,
		configPath:                    deps.ConfigPath,
		networkPath:                   deps.NetworkPath,
		ping:                          runICMPPing,
		forwardingMu:                  sync.Mutex{},
		announceIPv4:                  deps.AnnounceIPv4,
		announceIPv6:                  deps.AnnounceIPv6,
		requireAllFamilies:            deps.RequireAllFamilies,
		manualWithdraw:                false,
		hasForwarding:                 false,
		lastForwarding: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
		uptimePath:     "/proc/uptime",
		loadAvgPath:    "/proc/loadavg",
		meminfoPath:    "/proc/meminfo",
		statfsPath:     "/",
		componentProbe: sysinfo.NewLinuxProbe(),
	}
}

// GetHealth returns WAN reachability, forwarding
// readiness, and BGP summary flags over gRPC.
//
// Callstack: api > gRPC > [GetHealth]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli health)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - liveState.Snapshot (in wanstate)
//   - buildHealthResponse (daemon_rpc.go)
//
// What it does:
//  1. Takes a liveState snapshot when present.
//  2. Combines per-interface health, forwarding
//     status, and BGP summary flags.
//  3. Returns the response without gRPC errors.
//
// Example:
//
//	mwan-cli health with IPv4 up and IPv6 down
//	returns ipv4_ok true and ipv6_ok false.
func (s *Server) GetHealth(
	ctx context.Context,
	_ *mwanv1.GetHealthRequest,
) (*mwanv1.GetHealthResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	var snapshot *wanstate.Snapshot
	if s.liveState != nil {
		snap := s.liveState.Snapshot()
		snapshot = &snap
	}

	return s.buildHealthResponse(ctx, snapshot), nil
}

// Ping runs a bounded ICMP or ICMPv6 echo probe
// for the MwanDaemon.Ping RPC.
//
// Callstack: api > gRPC > [Ping]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli ping)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - s.ping / runICMPPing (ping.go)
//
// What it does:
//  1. Rejects an empty target with
//     codes.InvalidArgument.
//  2. Applies default count, timeout, and a
//     30-second outer deadline.
//  3. Runs the probe and reports received count;
//     socket or bind errors return Internal.
//
// Example:
//
//	mwan-cli ping 1.1.1.1 on enwan0 returns
//	success true and the received echo count.
func (s *Server) Ping(
	ctx context.Context,
	req *mwanv1.PingRequest,
) (*mwanv1.PingResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	target := strings.TrimSpace(req.GetTarget())
	if target == "" {
		return nil, status.Error(codes.InvalidArgument, "target is required")
	}

	count := req.GetCount()
	if count <= 0 {
		count = defaultPingCount
	}

	timeoutSec := req.GetTimeoutSeconds()
	if timeoutSec <= 0 {
		timeoutSec = defaultPingTimeoutSeconds
	}

	runCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()

	pinger := s.ping
	if pinger == nil {
		pinger = runICMPPing
	}

	result, err := pinger(
		runCtx,
		pingParams{
			target:        target,
			count:         count,
			timeout:       time.Duration(timeoutSec) * time.Second,
			bindInterface: strings.TrimSpace(req.GetBindInterface()),
		},
	)
	if err != nil {
		s.log.ErrorContext(ctx, "ping failed", "target", target, "error", err)

		return nil, status.Errorf(codes.Internal, "ping: %v", err)
	}

	return &mwanv1.PingResponse{
		Success:         result.packetsReceived > 0,
		PacketsReceived: result.packetsReceived,
	}, nil
}

// GetConfigState returns the config hash, file
// manifest, and server timestamp over gRPC.
//
// Callstack: api > gRPC > [GetConfigState]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - configmanifest.Read (in core/configmanifest)
//
// What it does:
//  1. Hashes configPath and networkPath without
//     changing host files.
//  2. Stamps LastChangeEpoch with current time.
//
// Example:
//
//	mwan-cli config-state returns the SHA-256
//	hash and file list for /etc/mwan.
func (s *Server) GetConfigState(
	ctx context.Context,
	_ *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	_ = s.enrichRPCContext(ctx)
	state := configmanifest.Read(s.configPath, s.networkPath, fsbackend.NewOS())
	loadedHash := ""
	if s.loadedNetworkHash != nil {
		loadedHash = s.loadedNetworkHash()
	}

	return &mwanv1.GetConfigStateResponse{
		ConfigHash:        state.ConfigHash,
		ConfigManifest:    state.ConfigManifest,
		LastChangeEpoch:   time.Now().Unix(),
		LoadedNetworkHash: loadedHash,
	}, nil
}

// GetSystemInfo reads host name, uptime, load,
// memory, and root disk usage over gRPC.
//
// Callstack: api > gRPC > [GetSystemInfo]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli sysinfo)
//
// Calls:
//   - readUptimeSecondsFrom (daemon_rpc.go)
//   - readLoadAverageFrom (daemon_rpc.go)
//   - readMeminfoKBFrom (daemon_rpc.go)
//   - statfsDiskBytes (daemon_rpc.go)
//
// What it does:
//  1. Reads hostname and host metrics from the
//     configured /proc and filesystem paths.
//  2. Converts KiB and statfs totals to bytes.
//  3. Returns codes.Internal on read failure.
//
// Example:
//
//	mwan-cli sysinfo returns hostname, uptime,
//	load average, memory, and root disk bytes.
func (s *Server) GetSystemInfo(
	ctx context.Context,
	_ *mwanv1.GetSystemInfoRequest,
) (*mwanv1.GetSystemInfoResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	host, err := os.Hostname()
	if err != nil {
		s.log.ErrorContext(ctx, "hostname", "error", err)

		return nil, status.Errorf(codes.Internal, "hostname: %v", err)
	}

	uptimeSec, err := readUptimeSecondsFrom(s.uptimePath)
	if err != nil {
		s.log.ErrorContext(ctx, "read uptime", "error", err)

		return nil, status.Errorf(codes.Internal, "uptime: %v", err)
	}

	loadAvg, err := readLoadAverageFrom(s.loadAvgPath)
	if err != nil {
		s.log.ErrorContext(ctx, "read loadavg", "error", err)

		return nil, status.Errorf(codes.Internal, "loadavg: %v", err)
	}

	memTotal, memAvail, err := readMeminfoKBFrom(s.meminfoPath)
	if err != nil {
		s.log.ErrorContext(ctx, "read meminfo", "error", err)

		return nil, status.Errorf(codes.Internal, "meminfo: %v", err)
	}

	memTotalBytes := memTotal * bytesPerKiB
	memAvailBytes := memAvail * bytesPerKiB
	memUsedBytes := memTotalBytes - memAvailBytes

	diskTotal, diskAvail, err := statfsDiskBytes(s.statfsPath)
	if err != nil {
		s.log.ErrorContext(ctx, "statfs root", "error", err)

		return nil, status.Errorf(codes.Internal, "disk: %v", err)
	}

	diskUsed := diskTotal - diskAvail
	collected := sysinfo.CollectComponents(ctx, s.componentProbe)

	components := make([]*mwanv1.ComponentVersion, 0, len(collected))
	for _, comp := range collected {
		components = append(
			components,
			&mwanv1.ComponentVersion{
				Name:        comp.Name,
				Description: comp.Description,
				Version:     comp.Version,
			},
		)
	}

	return &mwanv1.GetSystemInfoResponse{
		Hostname:         host,
		UptimeSeconds:    uptimeSec,
		LoadAverage:      loadAvg,
		MemoryUsedBytes:  memUsedBytes,
		MemoryTotalBytes: memTotalBytes,
		DiskUsedBytes:    diskUsed,
		DiskTotalBytes:   diskTotal,
		Components:       components,
	}, nil
}

// GetBGPStatus returns route announcement flags
// and per-peer BGP session state over gRPC.
//
// Callstack: api > gRPC > [GetBGPStatus]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli bgp)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - buildBGPStatus (daemon_rpc.go)
//
// What it does:
//  1. Returns codes.Unavailable when BGP is off.
//  2. Reads announcement flags and peer states
//     from the embedded BGP speaker.
//
// Example:
//
//	mwan-cli bgp status lists established peers
//	and whether default routes are announced.
func (s *Server) GetBGPStatus(
	ctx context.Context,
	_ *mwanv1.GetBGPStatusRequest,
) (*mwanv1.GetBGPStatusResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	if s.bgp == nil {
		return nil, status.Error(codes.Unavailable, "BGP not enabled")
	}

	return s.buildBGPStatus(ctx), nil
}

// AnnounceRoutes clears manual withdrawal and
// originates default routes over BGP.
//
// Callstack: api > gRPC > [AnnounceRoutes]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli bgp)
//
// Calls:
//   - s.forwardingStatus (in controller)
//   - s.bgp.ReconcileForwarding (in ibgp)
//   - s.bgp.AnnounceDefault (in ibgp)
//
// What it does:
//  1. Returns codes.Unavailable when BGP is off.
//  2. When forwarding gating is active, checks
//     that required families are up before
//     reconciling announcements.
//  3. Otherwise announces defaults directly and
//     clears manualWithdraw on success.
//
// Example:
//
//	mwan-cli bgp announce clears manual withdraw
//	and re-announces default routes when ready.
func (s *Server) AnnounceRoutes(
	ctx context.Context,
	_ *mwanv1.AnnounceRoutesRequest,
) (*mwanv1.AnnounceRoutesResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	if s.bgp == nil {
		return nil, status.Error(codes.Unavailable, "BGP not enabled")
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()

	gating := (s.announceIPv4 || s.announceIPv6) && (s.forwardingStatus != nil || s.hasForwarding)
	if gating {
		fwdStatus := s.lastForwarding
		if s.forwardingStatus != nil {
			fwdStatus = s.forwardingStatus()
		}

		ipv4Ready := fwdStatus.IPv4 == forwarding.StatusUp
		ipv6Ready := fwdStatus.IPv6 == forwarding.StatusUp
		if s.requireAllFamilies &&
			((s.announceIPv4 && !ipv4Ready) || (s.announceIPv6 && !ipv6Ready)) {
			return &mwanv1.AnnounceRoutesResponse{
				Success: false,
				Error:   "primary forwarding is not ready",
			}, nil
		}

		// When requireAllFamilies is false, at least one configured family must be up.
		anyReady := (s.announceIPv4 && ipv4Ready) || (s.announceIPv6 && ipv6Ready)
		if !s.requireAllFamilies && !anyReady {
			return &mwanv1.AnnounceRoutesResponse{
				Success: false,
				Error:   "no announced address families are ready",
			}, nil
		}

		if err := s.bgp.ReconcileForwarding(ctx, fwdStatus.IPv4, fwdStatus.IPv6); err != nil {
			return &mwanv1.AnnounceRoutesResponse{Success: false, Error: err.Error()}, nil
		}

		s.manualWithdraw = false

		return &mwanv1.AnnounceRoutesResponse{Success: true, Error: ""}, nil
	}

	if err := s.bgp.AnnounceDefault(); err != nil {
		return &mwanv1.AnnounceRoutesResponse{Success: false, Error: err.Error()}, nil
	}

	s.manualWithdraw = false

	return &mwanv1.AnnounceRoutesResponse{Success: true, Error: ""}, nil
}

// WithdrawRoutes latches manual withdrawal and
// withdraws BGP default routes over gRPC.
//
// Callstack: api > gRPC > [WithdrawRoutes]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli bgp)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - s.bgp.WithdrawDefault (in ibgp)
//
// What it does:
//  1. Returns codes.Unavailable when BGP is off.
//  2. Latches manualWithdraw so forwarding
//     updates do not re-announce routes.
//  3. Withdraws IPv4 and IPv6 default routes.
//
// Example:
//
//	mwan-cli bgp withdraw latches withdrawal and
//	removes 0.0.0.0/0 and ::/0 announcements.
func (s *Server) WithdrawRoutes(
	ctx context.Context,
	_ *mwanv1.WithdrawRoutesRequest,
) (*mwanv1.WithdrawRoutesResponse, error) {
	_ = s.enrichRPCContext(ctx)
	if s.bgp == nil {
		return nil, status.Error(codes.Unavailable, "BGP not enabled")
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()
	s.manualWithdraw = true

	if err := s.bgp.WithdrawDefault(); err != nil {
		return &mwanv1.WithdrawRoutesResponse{Success: false, Error: err.Error()}, nil
	}

	return &mwanv1.WithdrawRoutesResponse{Success: true, Error: ""}, nil
}

// GetForwardingStatus returns current IPv4 and
// IPv6 forwarding readiness over gRPC.
//
// Callstack: api > gRPC > [GetForwardingStatus]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli)
//
// Calls:
//   - currentForwardingStatus (forwarding.go)
//   - mapForwardingState (daemon_rpc.go)
//
// What it does:
//  1. Reads live forwarding status from the
//     controller or last cached update.
//  2. Maps each family state to proto enums.
//
// Example:
//
//	When IPv6 carrier drops on enwan0, the reply
//	reports IPv4 up and IPv6 down.
func (s *Server) GetForwardingStatus(
	ctx context.Context,
	_ *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	_ = s.enrichRPCContext(ctx)
	st := s.currentForwardingStatus()

	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mapForwardingState(st.IPv4),
		Ipv6: mapForwardingState(st.IPv6),
	}, nil
}

// GetStatus returns role, dataplane, forwarding,
// health, provider, and BGP status over gRPC.
//
// Callstack: api > gRPC > [GetStatus]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli status)
//
// Calls:
//   - liveState.Snapshot (in wanstate)
//   - currentForwardingStatus (forwarding.go)
//   - buildHealthResponse (daemon_rpc.go)
//   - buildProviderStatuses (daemon_rpc.go)
//   - buildBGPStatus (daemon_rpc.go)
//
// What it does:
//  1. Snapshots liveState and reads forwarding
//     readiness for IPv4 and IPv6.
//  2. Populates health, provider statuses, and
//     optional BGP state in one reply.
//
// Example:
//
//	mwan-cli status returns active dataplane,
//	provider health, BGP peers, and forwarding.
func (s *Server) GetStatus(
	ctx context.Context,
	_ *mwanv1.GetStatusRequest,
) (*mwanv1.GetStatusResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	var snapshot *wanstate.Snapshot
	if s.liveState != nil {
		snap := s.liveState.Snapshot()
		snapshot = &snap
	}

	dataplaneName := ""
	if s.dataplane != nil {
		dataplaneName = s.dataplane.Name()
	}

	fwdStatus := s.currentForwardingStatus()
	resp := &mwanv1.GetStatusResponse{
		Role:      s.role,
		Dataplane: dataplaneName,
		Forwarding: &mwanv1.GetForwardingStatusResponse{
			Ipv4: mapForwardingState(fwdStatus.IPv4),
			Ipv6: mapForwardingState(fwdStatus.IPv6),
		},
		Health:    s.buildHealthResponse(ctx, snapshot),
		Providers: nil,
		Bgp:       nil,
	}

	if snapshot != nil {
		resp.Providers = buildProviderStatuses(snapshot)
	}

	if s.bgp != nil {
		resp.Bgp = s.buildBGPStatus(ctx)
	}

	return resp, nil
}

// GetOVSRules returns the OVS bridge name and
// installed OpenFlow rule counters over gRPC.
//
// Callstack: api > gRPC > [GetOVSRules]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli ovs-rules)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - dataplane.RuleInspector.ReadRules
//
// What it does:
//  1. Type-asserts the active dataplane to
//     dataplane.RuleInspector and returns
//     Configured false when unsupported.
//  2. Queries the inspector for bridge rules
//     and packet counters.
//  3. Returns codes.Internal on query failure.
//
// Example:
//
//	mwan-cli ovs-rules on an OVS host returns
//	bridge br-wan and per-rule packet counters.
func (s *Server) GetOVSRules(
	ctx context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	inspector, ok := s.dataplane.(dataplane.RuleInspector)
	if !ok {
		return &mwanv1.GetOVSRulesResponse{
			Configured: false,
			Bridge:     "",
			Rules:      nil,
		}, nil
	}

	configured, bridge, rules, err := inspector.ReadRules(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "read OVS rules", "error", err)

		return nil, status.Errorf(codes.Internal, "read OVS rules: %v", err)
	}

	if !configured {
		return &mwanv1.GetOVSRulesResponse{
			Configured: false,
			Bridge:     "",
			Rules:      nil,
		}, nil
	}

	protoRules := make([]*mwanv1.OVSRule, 0, len(rules))
	for _, rule := range rules {
		entry := &mwanv1.OVSRule{
			Name:             rule.Name,
			Definition:       rule.Definition,
			Forwarding:       rule.Forwarding,
			Packets:          nil,
			OffloadedPackets: nil,
		}
		if rule.Packets != nil {
			packets := *rule.Packets
			entry.Packets = &packets
		}

		if rule.Offloaded != nil {
			offloaded := *rule.Offloaded
			entry.OffloadedPackets = &offloaded
		}

		protoRules = append(protoRules, entry)
	}

	return &mwanv1.GetOVSRulesResponse{
		Configured: true,
		Bridge:     bridge,
		Rules:      protoRules,
	}, nil
}

// WatchEvents streams live health transitions
// and config reload events until stream cancel.
//
// Callstack: api > gRPC > [WatchEvents]
//
// Called by:
//
//	gRPC MwanDaemon service (mwan-cli watch)
//
// Calls:
//   - enrichRPCContext (daemon_rpc.go)
//   - liveState.SubscribeEvents (in wanstate)
//   - daemonEventFromWanstate (daemon_rpc.go)
//
// What it does:
//  1. Subscribes to liveState events when
//     available and unsubscribes on exit.
//  2. Streams each health transition or config
//     change event to the gRPC client until
//     stream.Context() cancels or Send fails.
//
// Example:
//
//	mwan-cli watch receives a HealthTransition
//	event when enwan0 fails health probes and a
//	ConfigChanged event after a SIGHUP reload.
func (s *Server) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream mwanv1.MwanDaemon_WatchEventsServer,
) error {
	ctx := s.enrichRPCContext(stream.Context())
	if s.liveState == nil {
		<-ctx.Done()
		err := ctx.Err()
		if err != nil {
			s.log.WarnContext(ctx, "watch events stream ended", "err", err)

			return fmt.Errorf("watch events stream: %w", err)
		}

		return nil
	}

	events, unsubscribe := s.liveState.SubscribeEvents()
	defer unsubscribe()

	for {
		select {
		case <-ctx.Done():
			err := ctx.Err()
			if err != nil {
				s.log.WarnContext(ctx, "watch events stream ended", "err", err)

				return fmt.Errorf("watch events stream: %w", err)
			}

			return nil
		case ev, ok := <-events:
			if !ok {
				return nil
			}

			protoEvent := daemonEventFromWanstate(ev)
			if protoEvent == nil {
				continue
			}

			if err := stream.Send(protoEvent); err != nil {
				s.log.WarnContext(ctx, "watch events stream send failed", "err", err)

				return fmt.Errorf("send watch event: %w", err)
			}
		}
	}
}

func daemonEventFromWanstate(event wanstate.Event) *mwanv1.DaemonEvent {
	switch event.Kind {
	case wanstate.EventHealthTransition:
		if event.HealthTransition == nil {
			return nil
		}

		return &mwanv1.DaemonEvent{
			TimestampEpoch: event.Timestamp.Unix(),
			Event: &mwanv1.DaemonEvent_HealthTransition{
				HealthTransition: &mwanv1.HealthTransitionEvent{
					InterfaceName: event.HealthTransition.Iface,
					OldState:      string(event.HealthTransition.Previous),
					NewState:      string(event.HealthTransition.Current),
				},
			},
		}
	case wanstate.EventConfigChanged:
		if event.ConfigChange == nil {
			return nil
		}

		return &mwanv1.DaemonEvent{
			TimestampEpoch: event.Timestamp.Unix(),
			Event: &mwanv1.DaemonEvent_ConfigChanged{
				ConfigChanged: &mwanv1.ConfigChangedEvent{
					OldHash: event.ConfigChange.OldHash,
					NewHash: event.ConfigChange.NewHash,
				},
			},
		}
	default:
		return nil
	}
}

func (s *Server) enrichRPCContext(ctx context.Context) context.Context {
	peerInfo, _ := peer.FromContext(ctx)
	metadataMap, _ := metadata.FromIncomingContext(ctx)
	attrs := make([]correlation.IdentityAttribute, 0, rpcAttrCapacity)
	if peerInfo != nil && peerInfo.Addr != nil {
		attrs = append(
			attrs,
			correlation.IdentityAttribute{Key: "peer_addr", Value: peerInfo.Addr.String()},
			correlation.IdentityAttribute{Key: "transport", Value: peerInfo.Addr.Network()},
		)
	}

	if authorityValues := metadataMap.Get(":authority"); len(authorityValues) > 0 {
		attrs = append(
			attrs,
			correlation.IdentityAttribute{Key: "grpc_authority", Value: authorityValues[0]},
		)
	}

	if len(attrs) == 0 {
		return ctx
	}

	corr := correlation.FromContext(ctx).WithIdentityAttributes(attrs...)

	return correlation.WithContext(ctx, corr)
}

func (s *Server) buildHealthResponse(
	ctx context.Context,
	snapshot *wanstate.Snapshot,
) *mwanv1.GetHealthResponse {
	resp := &mwanv1.GetHealthResponse{
		Ipv4Ok:            false,
		Ipv6Ok:            false,
		WanInterfaces:     nil,
		FailedUnits:       nil,
		BgpAnnouncing:     false,
		BgpAllEstablished: false,
	}

	var anyV4Reachable, anyV6Reachable bool
	if snapshot != nil {
		names := collectMemberNames(snapshot)
		for _, name := range names {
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

			resp.WanInterfaces = append(
				resp.WanInterfaces,
				&mwanv1.WANStatus{
					Name:          ifaceName,
					LinkUp:        linkUp,
					Ipv4Reachable: v4Reachable,
					Ipv6Reachable: v6Reachable,
				},
			)
		}
	}

	fwd := s.currentForwardingStatus()
	switch fwd.IPv4 {
	case forwarding.StatusUp:
		resp.Ipv4Ok = true
	case forwarding.StatusDown:
		resp.Ipv4Ok = false
	case forwarding.StatusUnknown:
		resp.Ipv4Ok = anyV4Reachable
	default:
		resp.Ipv4Ok = anyV4Reachable
	}

	switch fwd.IPv6 {
	case forwarding.StatusUp:
		resp.Ipv6Ok = true
	case forwarding.StatusDown:
		resp.Ipv6Ok = false
	case forwarding.StatusUnknown:
		resp.Ipv6Ok = anyV6Reachable
	default:
		resp.Ipv6Ok = anyV6Reachable
	}

	if s.bgp != nil {
		st := s.bgp.Status(ctx)
		resp.BgpAnnouncing = st.Announcing
		resp.BgpAllEstablished = s.bgp.IsEstablished(ctx)
	}

	return resp
}

func (s *Server) buildBGPStatus(ctx context.Context) *mwanv1.GetBGPStatusResponse {
	bgpStatus := s.bgp.Status(ctx)
	resp := &mwanv1.GetBGPStatusResponse{
		Announcing:     bgpStatus.Announcing,
		AnnouncingIpv4: bgpStatus.AnnouncingV4,
		AnnouncingIpv6: bgpStatus.AnnouncingV6,
		AllEstablished: s.bgp.IsEstablished(ctx),
		Peers:          nil,
	}

	for _, peerStatus := range bgpStatus.Peers {
		resp.Peers = append(
			resp.Peers,
			&mwanv1.BGPPeerStatus{
				Address:      peerStatus.Address,
				Afi:          peerStatus.AFI,
				SessionState: peerStatus.State,
				Established:  peerStatus.Established,
				UpSinceEpoch: peerStatus.UpSince,
			},
		)
	}

	return resp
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

func readUptimeSecondsFrom(path string) (int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read uptime file failed", "path", path, "err", err)

		return 0, fmt.Errorf("read uptime %s: %w", path, err)
	}

	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, errUnexpectedUptimeFormat
	}

	secFloat, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		slog.Warn("parse uptime seconds failed", "path", path, "value", fields[0], "err", err)

		return 0, fmt.Errorf("parse uptime %s: %w", path, err)
	}

	return int64(secFloat), nil
}

func readLoadAverageFrom(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read loadavg file failed", "path", path, "err", err)

		return "", fmt.Errorf("read loadavg %s: %w", path, err)
	}

	fields := strings.Fields(string(data))
	if len(fields) < loadAvgFieldCount {
		return "", errUnexpectedLoadAvgFormat
	}

	return strings.Join(fields[:loadAvgFieldCount], " "), nil
}

func readMeminfoKBFrom(path string) (int64, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read meminfo file failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("read meminfo %s: %w", path, err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	var totalKB, availKB int64
	var gotTotal, gotAvail bool

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			value, ok := parseMeminfoLineKB(line)
			if !ok {
				return 0, 0, errParseMemTotal
			}

			totalKB = value
			gotTotal = true
		}

		if strings.HasPrefix(line, "MemAvailable:") {
			value, ok := parseMeminfoLineKB(line)
			if !ok {
				return 0, 0, errParseMemAvailable
			}

			availKB = value
			gotAvail = true
		}

		if gotTotal && gotAvail {
			break
		}
	}

	if err := scanner.Err(); err != nil {
		slog.Warn("scan meminfo file failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("scan meminfo %s: %w", path, err)
	}

	if !gotTotal || !gotAvail {
		return 0, 0, errMissingMeminfoFields
	}

	return totalKB, availKB, nil
}

func parseMeminfoLineKB(line string) (int64, bool) {
	_, rest, ok := strings.Cut(line, ":")
	if !ok {
		return 0, false
	}

	fields := strings.Fields(strings.TrimSpace(rest))
	if len(fields) < 1 {
		return 0, false
	}

	kilobytes, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}

	return kilobytes, true
}

func statfsDiskBytes(path string) (int64, int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		slog.Warn("statfs failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}

	blockSize := stat.Bsize
	if blockSize <= 0 {
		return 0, 0, errStatfsOverflow
	}

	blockSizeU64 := uint64(blockSize)
	maxBlocks := uint64(math.MaxInt64) / blockSizeU64
	if stat.Blocks > maxBlocks || stat.Bavail > maxBlocks {
		return 0, 0, errStatfsOverflow
	}

	totalU64 := stat.Blocks * blockSizeU64
	availU64 := stat.Bavail * blockSizeU64
	if totalU64 > math.MaxInt64 || availU64 > math.MaxInt64 {
		return 0, 0, errStatfsOverflow
	}

	total := int64(totalU64)
	avail := int64(availU64)

	return total, avail, nil
}

func mapForwardingState(st forwarding.Status) mwanv1.ForwardingState {
	switch st {
	case forwarding.StatusUp:
		return mwanv1.ForwardingState_FORWARDING_STATE_UP
	case forwarding.StatusDown:
		return mwanv1.ForwardingState_FORWARDING_STATE_DOWN
	case forwarding.StatusUnknown:
		return mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN
	default:
		return mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN
	}
}

func buildProviderStatuses(snapshot *wanstate.Snapshot) []*mwanv1.ProviderStatus {
	names := collectMemberNames(snapshot)
	providers := make([]*mwanv1.ProviderStatus, 0, len(names))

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
			&mwanv1.ProviderStatus{
				Name:          name,
				InterfaceName: ifaceName,
				LinkUp: resolveLinkUp(
					conn,
					hasConn,
					health,
					hasHealth,
					routing,
					hasRouting,
				),
				Ipv4Healthy:     memberFamilyHealthy(health, hasHealth, true),
				Ipv6Healthy:     memberFamilyHealthy(health, hasHealth, false),
				Ipv4Eligible:    hasRouting && routing.V4Ready,
				Ipv6Eligible:    hasRouting && routing.V6Ready,
				DelegatedPrefix: delegatedPrefix,
				Tier:            0,
				Weight:          0,
			},
		)
	}

	return providers
}
