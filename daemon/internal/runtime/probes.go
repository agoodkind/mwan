package runtime

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	coreapi "goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/configmanifest"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	"goodkind.io/mwan/daemon/internal/sysinfo"
)

const (
	bytesPerKiB       = 1024
	loadAvgFieldCount = 3
	uptimePath        = "/proc/uptime"
	loadAvgPath       = "/proc/loadavg"
	meminfoPath       = "/proc/meminfo"
	statfsPath        = "/"
)

var (
	errUnexpectedUptimeFormat  = errors.New("unexpected /proc/uptime format")
	errUnexpectedLoadAvgFormat = errors.New("unexpected /proc/loadavg format")
	errParseMemTotal           = errors.New("parse MemTotal")
	errParseMemAvailable       = errors.New("parse MemAvailable")
	errMissingMeminfoFields    = errors.New("meminfo missing MemTotal or MemAvailable")
	errStatfsOverflow          = errors.New("statfs disk byte count overflows int64")
)

type statusReaderAdapter struct {
	store            *wanstate.Store
	forwardingStatus func() forwarding.FamilyStatus
	backend          dataplane.Dataplane
}

func (a statusReaderAdapter) Snapshot() (wanstate.Snapshot, bool) {
	if a.store == nil {
		return wanstate.New().Snapshot(), false
	}

	return a.store.Snapshot(), true
}

func (a statusReaderAdapter) ForwardingStatus() forwarding.FamilyStatus {
	if a.forwardingStatus == nil {
		return forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		}
	}

	return a.forwardingStatus()
}

func (a statusReaderAdapter) DataplaneName() string {
	if a.backend == nil {
		return ""
	}

	return a.backend.Name()
}

func (a statusReaderAdapter) SubscribeEvents() (<-chan wanstate.Event, func()) {
	if a.store == nil {
		return nil, func() {}
	}

	return a.store.SubscribeEvents()
}

type metricsReaderAdapter struct {
	configured func() bool
	store      *wanstate.Store
}

func (a metricsReaderAdapter) CardMetricsConfigured() bool {
	if a.configured == nil {
		return false
	}

	return a.configured()
}

func (a metricsReaderAdapter) CardMetricsSnapshot() *cardmetrics.Snapshot {
	if a.store == nil {
		return nil
	}

	snap := a.store.Snapshot()

	return snap.CardMetrics
}

type ruleInspectorAdapter struct {
	backend dataplane.Dataplane
}

func (a ruleInspectorAdapter) ReadRules(
	ctx context.Context,
) (bool, string, []dataplane.Rule, error) {
	inspector, ok := a.backend.(dataplane.RuleInspector)
	if !ok {
		return false, "", nil, nil
	}

	configured, bridge, rules, err := inspector.ReadRules(ctx)
	if err != nil {
		slog.WarnContext(ctx, "read dataplane rules failed", "err", err)

		return configured, bridge, rules, fmt.Errorf("read dataplane rules: %w", err)
	}

	return configured, bridge, rules, nil
}

type pingerAdapter struct{}

func (pingerAdapter) Ping(
	ctx context.Context,
	req coreapi.PingRequest,
) (coreapi.PingResult, error) {
	result, err := runICMPPing(
		ctx,
		pingParams{
			target:        req.Target,
			count:         req.Count,
			timeout:       req.Timeout,
			bindInterface: req.BindInterface,
		},
	)
	if err != nil {
		return coreapi.PingResult{Success: false, PacketsReceived: 0}, err
	}

	return coreapi.PingResult{
		Success:         result.packetsReceived > 0,
		PacketsReceived: result.packetsReceived,
	}, nil
}

type configManifestReaderAdapter struct {
	configPath        string
	networkPath       string
	loadedNetworkHash func() string
}

func (a configManifestReaderAdapter) ReadConfigState(context.Context) coreapi.ConfigState {
	state := configmanifest.Read(a.configPath, a.networkPath, fsbackend.NewOS())
	loadedHash := ""
	if a.loadedNetworkHash != nil {
		loadedHash = a.loadedNetworkHash()
	}

	return coreapi.ConfigState{
		ConfigHash:        state.ConfigHash,
		ConfigManifest:    state.ConfigManifest,
		LastChangeEpoch:   time.Now().Unix(),
		LoadedNetworkHash: loadedHash,
	}
}

type systemInfoReaderAdapter struct {
	probe sysinfo.ProbePort
}

func (a systemInfoReaderAdapter) ReadSystemInfo(ctx context.Context) (coreapi.SystemInfo, error) {
	host, err := os.Hostname()
	if err != nil {
		slog.WarnContext(ctx, "read hostname failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("hostname: %w", err)
	}

	uptimeSec, err := readUptimeSecondsFrom(uptimePath)
	if err != nil {
		slog.WarnContext(ctx, "read uptime failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("uptime: %w", err)
	}

	loadAvg, err := readLoadAverageFrom(loadAvgPath)
	if err != nil {
		slog.WarnContext(ctx, "read loadavg failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("loadavg: %w", err)
	}

	memTotal, memAvail, err := readMeminfoKBFrom(meminfoPath)
	if err != nil {
		slog.WarnContext(ctx, "read meminfo failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("meminfo: %w", err)
	}

	memTotalBytes := memTotal * bytesPerKiB
	memAvailBytes := memAvail * bytesPerKiB
	memUsedBytes := memTotalBytes - memAvailBytes

	diskTotal, diskAvail, err := statfsDiskBytes(statfsPath)
	if err != nil {
		slog.WarnContext(ctx, "read disk usage failed", "err", err)

		return coreapi.SystemInfo{}, fmt.Errorf("disk: %w", err)
	}

	collected := sysinfo.CollectComponents(ctx, a.probe)

	components := make([]coreapi.ComponentVersion, 0, len(collected))
	for _, comp := range collected {
		components = append(
			components,
			coreapi.ComponentVersion{
				Name:        comp.Name,
				Description: comp.Description,
				Version:     comp.Version,
			},
		)
	}

	return coreapi.SystemInfo{
		Hostname:         host,
		UptimeSeconds:    uptimeSec,
		LoadAverage:      loadAvg,
		MemoryUsedBytes:  memUsedBytes,
		MemoryTotalBytes: memTotalBytes,
		DiskUsedBytes:    diskTotal - diskAvail,
		DiskTotalBytes:   diskTotal,
		Components:       components,
	}, nil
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

	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return 0, false
	}

	value, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}

	return value, true
}

func statfsDiskBytes(path string) (int64, int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		slog.Warn("statfs failed", "path", path, "err", err)

		return 0, 0, fmt.Errorf("statfs %s: %w", path, err)
	}

	if stat.Bsize < 0 {
		slog.Warn("statfs returned negative block size", "path", path, "bsize", stat.Bsize)

		return 0, 0, errStatfsOverflow
	}

	bsize := uint64(stat.Bsize)
	total := stat.Blocks * bsize
	avail := stat.Bavail * bsize
	if total > math.MaxInt64 || avail > math.MaxInt64 {
		return 0, 0, errStatfsOverflow
	}

	return int64(total), int64(avail), nil
}

const (
	defaultPingCount          = 2
	defaultPingTimeoutSeconds = 3
	icmpProtocolV4            = 1
	icmpProtocolV6            = 58
	icmpEchoIDMask            = 0xffff
	icmpReadBufferBytes       = 1500
)

var (
	errPingNoAddresses          = errors.New("no IP addresses found for ping target")
	errUnexpectedPacketConnType = errors.New("bind ping socket: unexpected packet conn type")
)

type pingParams struct {
	target        string
	count         int32
	timeout       time.Duration
	bindInterface string
}

type pingResult struct {
	packetsReceived int32
}

type icmpFamilySpec struct {
	isIPv6     bool
	network    string
	listenAddr string
	echoType   icmp.Type
	replyType  icmp.Type
	protoNum   int
}

func icmpSpecForAddr(addr netip.Addr) icmpFamilySpec {
	if addr.Is6() {
		return icmpFamilySpec{
			isIPv6:     true,
			network:    "ip6:ipv6-icmp",
			listenAddr: "::",
			echoType:   ipv6.ICMPTypeEchoRequest,
			replyType:  ipv6.ICMPTypeEchoReply,
			protoNum:   icmpProtocolV6,
		}
	}

	return icmpFamilySpec{
		isIPv6:     false,
		network:    "ip4:icmp",
		listenAddr: "0.0.0.0",
		echoType:   ipv4.ICMPTypeEcho,
		replyType:  ipv4.ICMPTypeEchoReply,
		protoNum:   icmpProtocolV4,
	}
}

func resolvePingTarget(ctx context.Context, target string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.Unmap(), nil
	}

	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target)
	if err != nil {
		slog.WarnContext(ctx, "resolve ping target failed", "target", target, "err", err)

		return netip.Addr{}, fmt.Errorf("resolve %q: %w", target, err)
	}

	for _, addr := range addrs {
		if addr.IsValid() {
			return addr.Unmap(), nil
		}
	}

	return netip.Addr{}, fmt.Errorf("%w: %q", errPingNoAddresses, target)
}

func runICMPPing(ctx context.Context, params pingParams) (pingResult, error) {
	targetAddr, err := resolvePingTarget(ctx, params.target)
	if err != nil {
		return pingResult{}, err
	}

	spec := icmpSpecForAddr(targetAddr)
	conn, err := icmp.ListenPacket(spec.network, spec.listenAddr)
	if err != nil {
		slog.WarnContext(ctx, "open ICMP socket failed", "network", spec.network, "err", err)

		return pingResult{}, fmt.Errorf("listen %s: %w", spec.network, err)
	}

	defer func() { _ = conn.Close() }()

	if params.bindInterface != "" {
		if err := bindICMPToDevice(conn, spec.isIPv6, params.bindInterface); err != nil {
			return pingResult{}, err
		}
	}

	echoID := os.Getpid() & icmpEchoIDMask
	dst := &net.IPAddr{IP: targetAddr.AsSlice()}
	readBuf := make([]byte, icmpReadBufferBytes)
	var received int32

	for seq := 1; seq <= int(params.count); seq++ {
		if ctx.Err() != nil {
			break
		}

		msg := icmp.Message{
			Type: spec.echoType,
			Code: 0,
			Body: &icmp.Echo{
				ID:   echoID,
				Seq:  seq,
				Data: []byte("mwan-ping"),
			},
		}
		payload, marshalErr := msg.Marshal(nil)
		if marshalErr != nil {
			slog.WarnContext(ctx, "marshal ICMP echo failed", "err", marshalErr)

			return pingResult{}, fmt.Errorf("marshal echo: %w", marshalErr)
		}

		deadline := time.Now().Add(params.timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}

		if err := conn.SetReadDeadline(deadline); err != nil {
			slog.WarnContext(ctx, "set ICMP read deadline failed", "err", err)

			return pingResult{}, fmt.Errorf("set read deadline: %w", err)
		}

		if _, err := conn.WriteTo(payload, dst); err != nil {
			slog.WarnContext(ctx, "send ICMP echo failed", "target", targetAddr, "err", err)

			return pingResult{}, fmt.Errorf("send echo to %s: %w", targetAddr, err)
		}

		if waitForEchoReply(conn, readBuf, spec, targetAddr, echoID, seq) {
			received++
		}
	}

	return pingResult{packetsReceived: received}, nil
}

func waitForEchoReply(
	conn *icmp.PacketConn,
	readBuf []byte,
	spec icmpFamilySpec,
	targetAddr netip.Addr,
	echoID int,
	seq int,
) bool {
	for {
		bytesRead, peer, err := conn.ReadFrom(readBuf)
		if err != nil {
			return false
		}

		if !matchesICMPReply(readBuf[:bytesRead], spec, echoID, seq) {
			continue
		}

		if peerMatchesAddr(peer, targetAddr) {
			return true
		}
	}
}

func matchesICMPReply(packet []byte, spec icmpFamilySpec, echoID int, seq int) bool {
	msg, err := icmp.ParseMessage(spec.protoNum, packet)
	if err != nil || msg.Type != spec.replyType {
		return false
	}

	echo, ok := msg.Body.(*icmp.Echo)

	return ok && echo.ID == echoID && echo.Seq == seq
}

func peerMatchesAddr(peer net.Addr, target netip.Addr) bool {
	ipAddr, isIPAddr := peer.(*net.IPAddr)
	if !isIPAddr {
		return false
	}

	peerAddr, validAddr := netip.AddrFromSlice(ipAddr.IP)
	if !validAddr {
		return false
	}

	return peerAddr.Unmap() == target.Unmap()
}

func bindICMPToDevice(conn *icmp.PacketConn, isIPv6 bool, iface string) error {
	var packetConn net.PacketConn
	if isIPv6 {
		packetConn = conn.IPv6PacketConn().PacketConn
	} else {
		packetConn = conn.IPv4PacketConn().PacketConn
	}

	ipConn, ok := packetConn.(*net.IPConn)
	if !ok {
		slog.Warn(
			"bind ping socket got unexpected conn type",
			"iface",
			iface,
			"type",
			fmt.Sprintf("%T", packetConn),
		)

		return fmt.Errorf("%w: %T", errUnexpectedPacketConnType, packetConn)
	}

	syscallConn, err := ipConn.SyscallConn()
	if err != nil {
		slog.Warn("bind ping socket SyscallConn failed", "iface", iface, "err", err)

		return fmt.Errorf("bind ping socket: SyscallConn: %w", err)
	}

	var bindErr error
	controlErr := syscallConn.Control(func(fileDescriptor uintptr) {
		bindErr = unix.SetsockoptString(
			int(fileDescriptor),
			unix.SOL_SOCKET,
			unix.SO_BINDTODEVICE,
			iface,
		)
	})
	if controlErr != nil {
		slog.Warn("bind ping socket control failed", "iface", iface, "err", controlErr)

		return fmt.Errorf("bind ping socket for %q: %w", iface, controlErr)
	}

	if bindErr != nil {
		slog.Warn("bind ping socket SO_BINDTODEVICE failed", "iface", iface, "err", bindErr)

		return fmt.Errorf("setsockopt SO_BINDTODEVICE %q: %w", iface, bindErr)
	}

	return nil
}
