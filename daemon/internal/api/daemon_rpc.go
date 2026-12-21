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
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"goodkind.io/mwan/daemon/internal/configstate"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/internal/tracing"
	"goodkind.io/mwan/daemon/internal/wanstate"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	rpcAttrCapacity    = 4
	pingTimeout        = 30 * time.Second
	minPingMatchGroups = 2
	bytesPerKiB        = 1024
	loadAvgFieldCount  = 3
)

var (
	pingReceivedRE             = regexp.MustCompile(`(\d+)\s+received`)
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

	log              *slog.Logger
	bgp              BGPController
	liveState        *wanstate.Store
	forwardingStatus func() forwarding.FamilyStatus
	ovsRules         func(
		ctx context.Context,
	) (configured bool, bridge string, rules []ovsreport.Rule, err error)
	role               string
	dataplane          string
	configPath         string
	clock              clock
	forwardingMu       sync.Mutex
	announceIPv4       bool
	announceIPv6       bool
	requireAllFamilies bool
	manualWithdraw     bool
	hasForwarding      bool
	lastForwarding     forwarding.FamilyStatus

	// Overridable filesystem paths so unit tests can inject synthetic host metrics.
	uptimePath  string
	loadAvgPath string
	meminfoPath string
	statfsPath  string
}

// NewServer builds a MwanDaemon gRPC Server during daemon startup from log
// and optional live subsystem dependencies in deps.
//
// Nil fields in deps disable the corresponding subsystem (for example, BGP
// RPCs return codes.Unavailable when deps.BGP is nil). Host metric paths
// default to /proc/uptime, /proc/loadavg, /proc/meminfo, and /.
//
// Example:
//
//	Input:  daemon startup with Role "primary" and BGP speaker attached
//	Output: Server ready to register on the MwanDaemon gRPC listener.
func NewServer(log *slog.Logger, deps Dependencies) *Server {
	return &Server{
		UnimplementedMwanDaemonServer: mwanv1.UnimplementedMwanDaemonServer{},
		log:                           log,
		bgp:                           deps.BGP,
		liveState:                     deps.LiveState,
		forwardingStatus:              deps.ForwardingStatus,
		ovsRules:                      deps.OVSRules,
		role:                          deps.Role,
		dataplane:                     deps.Dataplane,
		configPath:                    deps.ConfigPath,
		clock:                         realClock{},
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
		uptimePath:  "/proc/uptime",
		loadAvgPath: "/proc/loadavg",
		meminfoPath: "/proc/meminfo",
		statfsPath:  "/",
	}
}

// GetHealth returns per-interface reachability, per-family forwarding
// readiness, and BGP summary flags for the MwanDaemon.GetHealth RPC.
//
// It snapshots Server.liveState when present, overlays the latest
// forwarding status, and queries Server.bgp when BGP is enabled. The RPC
// never returns a gRPC error.
//
// Example:
//
//	Input:  mwan-cli health against primary daemon with IPv4 up, IPv6 down
//	Output: GetHealthResponse with ipv4_ok true and ipv6_ok false.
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

// Ping executes a bounded ICMP echo probe using ping or ping6 for the
// MwanDaemon.Ping RPC.
//
// A blank target returns codes.InvalidArgument. Non-zero ping exit codes
// return a PingResponse with Success set to false rather than an RPC error;
// exec startup failures are logged and returned as codes.Internal.
//
// Example:
//
//	Input:  mwan-cli ping 1.1.1.1 --iface enatt0
//	Output: PingResponse with reachable=true and measured round-trip time.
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
		count = 2
	}

	timeoutSec := req.GetTimeoutSeconds()
	if timeoutSec <= 0 {
		timeoutSec = 3
	}

	bin := "ping"
	if strings.Contains(target, ":") {
		bin = "ping6"
	}

	args := []string{
		"-c",
		strconv.FormatInt(int64(count), 10),
		"-W",
		strconv.FormatInt(int64(timeoutSec), 10),
	}
	if bind := strings.TrimSpace(req.GetBindInterface()); bind != "" {
		args = append(args, "-I", bind)
	}

	args = append(args, target)

	runCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	out, err := cmd.Output()
	stdout := string(out)
	packets := parsePingReceivedCount(stdout)

	resp := &mwanv1.PingResponse{
		Success:         false,
		PacketsReceived: packets,
	}
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			resp.Success = exitErr.ExitCode() == 0

			return resp, nil
		}

		s.log.ErrorContext(ctx, "ping exec", "binary", bin, "error", err)

		return nil, status.Errorf(codes.Internal, "ping: %v", err)
	}

	resp.Success = true

	return resp, nil
}

// GetConfigState returns the current gateway configuration hash, file
// manifest, and server timestamp for the MwanDaemon.GetConfigState RPC.
//
// It delegates hashing to configstate.Read using Server.configPath and
// stamps LastChangeEpoch from Server.clock without mutating host files.
//
// Example:
//
//	Input:  mwan-cli config-state against /etc/mwan
//	Output: GetConfigStateResponse containing composite SHA-256 hash.
func (s *Server) GetConfigState(
	ctx context.Context,
	_ *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	_ = s.enrichRPCContext(ctx)
	state := configstate.Read(s.configPath)

	return &mwanv1.GetConfigStateResponse{
		ConfigHash:      state.ConfigHash,
		ConfigManifest:  state.ConfigManifest,
		LastChangeEpoch: s.clock.Now().Unix(),
	}, nil
}

// GetSystemInfo collects hostname, uptime, load average, memory, and root
// disk usage for the MwanDaemon.GetSystemInfo RPC.
//
// Each host metric is read from the paths configured on Server. Any read or
// parse failure is logged through Server.log and returned as codes.Internal.
//
// Example:
//
//	Input:  mwan-cli sysinfo against Linux gateway host
//	Output: GetSystemInfoResponse with hostname, kernel, uptime, memory.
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

	return &mwanv1.GetSystemInfoResponse{
		Hostname:         host,
		UptimeSeconds:    uptimeSec,
		LoadAverage:      loadAvg,
		MemoryUsedBytes:  memUsedBytes,
		MemoryTotalBytes: memTotalBytes,
		DiskUsedBytes:    diskUsed,
		DiskTotalBytes:   diskTotal,
	}, nil
}

// GetBGPStatus reports route-announcement flags and per-peer BGP session
// state for the MwanDaemon.GetBGPStatus RPC.
//
// When Server.bgp is nil, GetBGPStatus returns codes.Unavailable.
//
// Example:
//
//	Input:  mwan-cli bgp status while peer 10.0.0.2 is Established
//	Output: GetBGPStatusResponse listing active peers and route counts.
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

// AnnounceRoutes clears any manual withdrawal and originates default routes
// on Server.bgp for the MwanDaemon.AnnounceRoutes RPC.
//
// When Server.bgp is nil it returns codes.Unavailable. When forwarding
// gating is active, AnnounceRoutes verifies that required families are up
// before reconciling announcements, returning Success=false with Error set
// when gating blocks origination.
//
// Example:
//
//	Input:  mwan-cli bgp announce on primary gateway
//	Output: manual withdraw cleared and default routes re-announced.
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

// WithdrawRoutes marks BGP routes as manually withdrawn and withdraws
// default announcements for the MwanDaemon.WithdrawRoutes RPC.
//
// Setting Server.manualWithdraw prevents subsequent UpdateForwardingStatus
// calls from re-announcing routes until AnnounceRoutes succeeds. When
// Server.bgp is nil, WithdrawRoutes returns codes.Unavailable.
//
// Example:
//
//	Input:  mwan-cli bgp withdraw before gateway maintenance
//	Output: manual withdraw latched and 0.0.0.0/0 and ::/0 withdrawn.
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

// GetForwardingStatus returns the current IPv4 and IPv6 forwarding readiness
// enums for the MwanDaemon.GetForwardingStatus RPC.
//
// It reads from Server.forwardingStatus when injected, or falls back to the
// last value recorded by UpdateForwardingStatus.
//
// Example:
//
//	Input:  mwan-cli forwarding status after enatt0 loses IPv6 carrier
//	Output: GetForwardingStatusResponse with IPv4 up and IPv6 down.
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

// GetStatus aggregates role, dataplane, forwarding readiness, health,
// provider status, and BGP state for the MwanDaemon.GetStatus RPC.
//
// Providers are populated from Server.liveState when present and Bgp is
// populated from Server.bgp when BGP is enabled.
//
// Example:
//
//	Input:  mwan-cli status --output json
//	Output: GetStatusResponse with providers, BGP state, and forwarding.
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

	fwdStatus := s.currentForwardingStatus()
	resp := &mwanv1.GetStatusResponse{
		Role:      s.role,
		Dataplane: s.dataplane,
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

// GetOVSRules returns the configured Open vSwitch bridge and flow rule
// counters for the MwanDaemon.GetOVSRules RPC.
//
// When Server.ovsRules is nil or reports unconfigured, GetOVSRules returns
// Configured=false. Query errors are logged and returned as codes.Internal.
//
// Example:
//
//	Input:  mwan-cli ovs rules on an OVS dataplane host with bridge br-wan
//	Output: GetOVSRulesResponse with bridge name and OpenFlow rule list.
func (s *Server) GetOVSRules(
	ctx context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	if s.ovsRules == nil {
		return &mwanv1.GetOVSRulesResponse{
			Configured: false,
			Bridge:     "",
			Rules:      nil,
		}, nil
	}

	configured, bridge, rules, err := s.ovsRules(ctx)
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

// WatchEvents holds a server-streaming RPC open until the client cancels
// stream.Context() for the MwanDaemon.WatchEvents RPC.
//
// When the stream context ends, WatchEvents logs the context error and
// returns it wrapped.
//
// Example:
//
//	Input:  mwan-cli watch subscribes to daemon events until Ctrl-C
//	Output: live events streamed until client cancels and RPC returns.
func (s *Server) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream mwanv1.MwanDaemon_WatchEventsServer,
) error {
	ctx := s.enrichRPCContext(stream.Context())
	<-ctx.Done()
	err := ctx.Err()
	if err != nil {
		s.log.WarnContext(ctx, "watch events stream ended", "err", err)

		return fmt.Errorf("watch events stream: %w", err)
	}

	return nil
}

func (s *Server) enrichRPCContext(ctx context.Context) context.Context {
	peerInfo, _ := peer.FromContext(ctx)
	metadataMap, _ := metadata.FromIncomingContext(ctx)
	attrs := make([]slog.Attr, 0, rpcAttrCapacity)
	if peerInfo != nil && peerInfo.Addr != nil {
		attrs = append(
			attrs,
			slog.String("peer_addr", peerInfo.Addr.String()),
			slog.String("transport", peerInfo.Addr.Network()),
		)
	}

	if authorityValues := metadataMap.Get(":authority"); len(authorityValues) > 0 {
		attrs = append(attrs, slog.String("grpc_authority", authorityValues[0]))
	}

	return tracing.WithAttrs(ctx, attrs...)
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

	return health.Verdict == wanstate.HealthHealthy
}

func parsePingReceivedCount(stdout string) int32 {
	matches := pingReceivedRE.FindStringSubmatch(stdout)
	if len(matches) < minPingMatchGroups {
		return 0
	}

	// The regex capture is strictly digits, so ParseInt cannot fail on syntax.
	parsed, _ := strconv.ParseInt(matches[1], 10, 32)

	return int32(parsed)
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
