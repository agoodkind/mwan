package api

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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

var pingReceivedRE = regexp.MustCompile(`(\d+)\s+received`)

type Server struct {
	mwanv1.UnimplementedMwanDaemonServer
	log                *slog.Logger
	bgp                BGPController
	liveState          *wanstate.Store
	forwardingStatus   func() forwarding.FamilyStatus
	ovsRules           func(ctx context.Context) (configured bool, bridge string, rules []ovsreport.Rule, err error)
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

func (s *Server) enrichRPCContext(ctx context.Context) context.Context {
	peerInfo, _ := peer.FromContext(ctx)
	metadataMap, _ := metadata.FromIncomingContext(ctx)
	attrs := make([]slog.Attr, 0, 4)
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

func (s *Server) buildHealthResponse(
	ctx context.Context,
	snapshot *wanstate.Snapshot,
) *mwanv1.GetHealthResponse {
	resp := &mwanv1.GetHealthResponse{}

	var anyV4Reachable, anyV6Reachable bool
	if snapshot != nil {
		names := collectMemberNames(snapshot)
		for _, name := range names {
			conn, hasConn := snapshot.Connections[name]
			health, hasHealth := snapshot.Health[name]
			routing, hasRouting := snapshot.Routing[name]

			ifaceName := resolveInterfaceName(name, conn, hasConn)
			v4Reachable := memberFamilyHealthy(health, hasHealth, true) || (!hasHealth && routing.V4Ready)
			v6Reachable := memberFamilyHealthy(health, hasHealth, false) || (!hasHealth && routing.V6Ready)
			linkUp := resolveLinkUp(conn, hasConn, health, hasHealth, routing, hasRouting)

			if v4Reachable || routing.V4Ready {
				anyV4Reachable = true
			}
			if v6Reachable || routing.V6Ready {
				anyV6Reachable = true
			}

			resp.WanInterfaces = append(resp.WanInterfaces, &mwanv1.WANStatus{
				Name:          ifaceName,
				LinkUp:        linkUp,
				Ipv4Reachable: v4Reachable,
				Ipv6Reachable: v6Reachable,
			})
		}
	}

	fwd, _ := s.currentForwardingStatus()
	switch fwd.IPv4 {
	case forwarding.StatusUp:
		resp.Ipv4Ok = true
	case forwarding.StatusDown:
		resp.Ipv4Ok = false
	default:
		resp.Ipv4Ok = anyV4Reachable
	}
	switch fwd.IPv6 {
	case forwarding.StatusUp:
		resp.Ipv6Ok = true
	case forwarding.StatusDown:
		resp.Ipv6Ok = false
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

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	out, err := cmd.Output()
	stdout := string(out)
	packets := parsePingReceivedCount(stdout)

	resp := &mwanv1.PingResponse{
		PacketsReceived: packets,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			resp.Success = exitErr.ExitCode() == 0
			return resp, nil
		}
		s.log.ErrorContext(ctx, "ping exec", "binary", bin, "error", err)
		return nil, status.Errorf(codes.Internal, "ping: %v", err)
	}
	resp.Success = true
	return resp, nil
}

func parsePingReceivedCount(stdout string) int32 {
	m := pingReceivedRE.FindStringSubmatch(stdout)
	if len(m) < 2 {
		return 0
	}
	// The regex capture is strictly digits, so ParseInt cannot fail on syntax.
	n, _ := strconv.ParseInt(m[1], 10, 32)
	return int32(n)
}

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
	memTotalBytes := memTotal * 1024
	memAvailBytes := memAvail * 1024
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

func readUptimeSecondsFrom(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	if len(fields) < 1 {
		return 0, fmt.Errorf("unexpected /proc/uptime format")
	}
	secFloat, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, err
	}
	return int64(secFloat), nil
}

func readLoadAverageFrom(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return "", fmt.Errorf("unexpected /proc/loadavg format")
	}
	return strings.Join(fields[:3], " "), nil
}

func readMeminfoKBFrom(path string) (totalKB int64, availKB int64, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	var gotTotal, gotAvail bool
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			v, ok := parseMeminfoLineKB(line)
			if !ok {
				return 0, 0, fmt.Errorf("parse MemTotal")
			}
			totalKB = v
			gotTotal = true
		}
		if strings.HasPrefix(line, "MemAvailable:") {
			v, ok := parseMeminfoLineKB(line)
			if !ok {
				return 0, 0, fmt.Errorf("parse MemAvailable")
			}
			availKB = v
			gotAvail = true
		}
		if gotTotal && gotAvail {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}
	if !gotTotal || !gotAvail {
		return 0, 0, fmt.Errorf("meminfo missing MemTotal or MemAvailable")
	}
	return totalKB, availKB, nil
}

func parseMeminfoLineKB(line string) (int64, bool) {
	idx := strings.IndexByte(line, ':')
	if idx < 0 {
		return 0, false
	}
	rest := strings.TrimSpace(line[idx+1:])
	fields := strings.Fields(rest)
	if len(fields) < 1 {
		return 0, false
	}
	kb, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	return kb, true
}

func statfsDiskBytes(path string) (total int64, avail int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	bs := int64(st.Bsize)
	total = int64(st.Blocks) * bs
	avail = int64(st.Bavail) * bs
	return total, avail, nil
}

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

func (s *Server) buildBGPStatus(ctx context.Context) *mwanv1.GetBGPStatusResponse {
	st := s.bgp.Status(ctx)
	resp := &mwanv1.GetBGPStatusResponse{
		Announcing:     st.Announcing,
		AnnouncingIpv4: st.AnnouncingV4,
		AnnouncingIpv6: st.AnnouncingV6,
		AllEstablished: s.bgp.IsEstablished(ctx),
	}
	for _, p := range st.Peers {
		resp.Peers = append(
			resp.Peers,
			&mwanv1.BGPPeerStatus{
				Address:      p.Address,
				Afi:          p.AFI,
				SessionState: p.State,
				Established:  p.Established,
				UpSinceEpoch: p.UpSince,
			},
		)
	}
	return resp
}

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
		st := s.lastForwarding
		if s.forwardingStatus != nil {
			st = s.forwardingStatus()
		}

		ipv4Ready := st.IPv4 == forwarding.StatusUp
		ipv6Ready := st.IPv6 == forwarding.StatusUp
		if s.requireAllFamilies && ((s.announceIPv4 && !ipv4Ready) || (s.announceIPv6 && !ipv6Ready)) {
			return &mwanv1.AnnounceRoutesResponse{
				Success: false,
				Error:   "primary forwarding is not ready",
			}, nil
		}

		// When requireAllFamilies is false, at least one configured family must be up.
		if !s.requireAllFamilies && !(s.announceIPv4 && ipv4Ready) && !(s.announceIPv6 && ipv6Ready) {
			return &mwanv1.AnnounceRoutesResponse{
				Success: false,
				Error:   "no announced address families are ready",
			}, nil
		}

		if err := s.bgp.ReconcileForwarding(ctx, st.IPv4, st.IPv6); err != nil {
			return &mwanv1.AnnounceRoutesResponse{Success: false, Error: err.Error()}, nil
		}

		s.manualWithdraw = false
		return &mwanv1.AnnounceRoutesResponse{Success: true}, nil
	}

	if err := s.bgp.AnnounceDefault(); err != nil {
		return &mwanv1.AnnounceRoutesResponse{Success: false, Error: err.Error()}, nil
	}
	s.manualWithdraw = false
	return &mwanv1.AnnounceRoutesResponse{Success: true}, nil
}

func (s *Server) WithdrawRoutes(
	ctx context.Context,
	_ *mwanv1.WithdrawRoutesRequest,
) (*mwanv1.WithdrawRoutesResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	if s.bgp == nil {
		return nil, status.Error(codes.Unavailable, "BGP not enabled")
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()
	s.manualWithdraw = true

	if err := s.bgp.WithdrawDefault(); err != nil {
		return &mwanv1.WithdrawRoutesResponse{Success: false, Error: err.Error()}, nil
	}
	return &mwanv1.WithdrawRoutesResponse{Success: true}, nil
}

func (s *Server) GetForwardingStatus(
	ctx context.Context,
	_ *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	_ = s.enrichRPCContext(ctx)
	st, _ := s.currentForwardingStatus()
	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mapForwardingState(st.IPv4),
		Ipv6: mapForwardingState(st.IPv6),
	}, nil
}

func mapForwardingState(st forwarding.Status) mwanv1.ForwardingState {
	switch st {
	case forwarding.StatusUp:
		return mwanv1.ForwardingState_FORWARDING_STATE_UP
	case forwarding.StatusDown:
		return mwanv1.ForwardingState_FORWARDING_STATE_DOWN
	default:
		return mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN
	}
}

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

	fwdStatus, _ := s.currentForwardingStatus()
	resp := &mwanv1.GetStatusResponse{
		Role:      s.role,
		Dataplane: s.dataplane,
		Forwarding: &mwanv1.GetForwardingStatusResponse{
			Ipv4: mapForwardingState(fwdStatus.IPv4),
			Ipv6: mapForwardingState(fwdStatus.IPv6),
		},
		Health: s.buildHealthResponse(ctx, snapshot),
	}

	if snapshot != nil {
		resp.Providers = buildProviderStatuses(snapshot)
	}

	if s.bgp != nil {
		resp.Bgp = s.buildBGPStatus(ctx)
	}

	return resp, nil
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

		providers = append(providers, &mwanv1.ProviderStatus{
			Name:            name,
			InterfaceName:   ifaceName,
			LinkUp:          resolveLinkUp(conn, hasConn, health, hasHealth, routing, hasRouting),
			Ipv4Healthy:     memberFamilyHealthy(health, hasHealth, true),
			Ipv6Healthy:     memberFamilyHealthy(health, hasHealth, false),
			Ipv4Eligible:    hasRouting && routing.V4Ready,
			Ipv6Eligible:    hasRouting && routing.V6Ready,
			DelegatedPrefix: delegatedPrefix,
		})
	}
	return providers
}

func (s *Server) GetOVSRules(
	ctx context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	ctx = s.enrichRPCContext(ctx)
	if s.ovsRules == nil {
		return &mwanv1.GetOVSRulesResponse{Configured: false}, nil
	}

	configured, bridge, rules, err := s.ovsRules(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "read OVS rules", "error", err)
		return nil, status.Errorf(codes.Internal, "read OVS rules: %v", err)
	}
	if !configured {
		return &mwanv1.GetOVSRulesResponse{Configured: false}, nil
	}

	protoRules := make([]*mwanv1.OVSRule, 0, len(rules))
	for _, rule := range rules {
		entry := &mwanv1.OVSRule{
			Name:       rule.Name,
			Definition: rule.Definition,
			Forwarding: rule.Forwarding,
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

func (s *Server) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream mwanv1.MwanDaemon_WatchEventsServer,
) error {
	_ = s.enrichRPCContext(stream.Context())
	<-stream.Context().Done()
	return stream.Context().Err()
}
