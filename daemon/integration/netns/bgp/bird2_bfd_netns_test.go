//go:build netns

package bgp_test

// Real BIRD 2 integration tests verify single-hop BFD over an internal BGP
// session across isolated network namespaces.
//
// Example:
//
//	Speaker at 10.250.250.1 peers with BIRD 2 at 10.250.250.2 over a veth
//	pair with 100 ms BFD timers and a 30 s BGP hold timer. Bringing peer0
//	down triggers fast BFD failure detection and withdraws 198.51.100.0/24
//	well before the 30 s BGP hold timer expires.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/daemon/internal/backends/gobgp"
)

const (
	birdTestASN            = 65001
	birdTestSpeakerDev     = "mwan0"
	birdTestPeerDev        = "peer0"
	birdTestSpeakerAddr    = "10.250.250.1"
	birdTestSpeakerCIDR    = "10.250.250.1/24"
	birdTestPeerAddr       = "10.250.250.2"
	birdTestPeerCIDR       = "10.250.250.2/24"
	birdTestAnnouncedCIDR  = "198.51.100.0/24"
	birdTestHoldSeconds    = 30
	birdTestKeepaliveSecs  = 10
	birdTestBFDMinTxMillis = 100
	birdTestBFDMinRxMillis = 100
	birdTestBFDMultiplier  = 3
	birdTestChildTimeout   = 30 * time.Second
	birdTestEstablishWait  = 15 * time.Second
	birdTestFastFailWait   = 5 * time.Second
	birdTestPollInterval   = 25 * time.Millisecond
)

type signalBFDNotifier struct {
	mu     sync.Mutex
	active map[string]bool
	ch     chan struct{}
}

func newSignalBFDNotifier() *signalBFDNotifier {
	return &signalBFDNotifier{
		mu:     sync.Mutex{},
		active: make(map[string]bool),
		ch:     make(chan struct{}, 1),
	}
}

func (n *signalBFDNotifier) Notify(_ context.Context, event notify.Event) {
	n.mu.Lock()
	n.active[event.Kind+"|"+event.Key] = true
	n.mu.Unlock()
	signalNonBlocking(n.ch)
}

func (n *signalBFDNotifier) Resolve(
	_ context.Context,
	kind string,
	key string,
	_ string,
	_ ...slog.Attr,
) {
	n.mu.Lock()
	delete(n.active, kind+"|"+key)
	n.mu.Unlock()
	signalNonBlocking(n.ch)
}

func (n *signalBFDNotifier) Active(kind, key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.active[kind+"|"+key]
}

type signalRouteSink struct {
	mu     sync.Mutex
	routes []bgpsession.LearnedRoute
	ch     chan struct{}
}

func newSignalRouteSink() *signalRouteSink {
	return &signalRouteSink{
		mu:     sync.Mutex{},
		routes: nil,
		ch:     make(chan struct{}, 1),
	}
}

func (s *signalRouteSink) SetLearnedRoutes(routes []bgpsession.LearnedRoute) {
	s.mu.Lock()
	s.routes = append([]bgpsession.LearnedRoute(nil), routes...)
	s.mu.Unlock()
	signalNonBlocking(s.ch)
}

func (s *signalRouteSink) hasPrefix(prefix netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, route := range s.routes {
		if route.Prefix == prefix {
			return true
		}
	}

	return false
}

func signalNonBlocking(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

type birdPeerEnv struct {
	peerNS       netns.NsHandle
	peerHandle   *netlink.Handle
	controlSock  string
	birdCmd      *exec.Cmd
	birdLogPath  string
	cancelDaemon context.CancelFunc
}

func runIsolatedBirdNetnsChild(t *testing.T, childEnv string) bool {
	t.Helper()

	if os.Getenv(childEnv) == "1" {
		return true
	}

	if os.Geteuid() != 0 {
		t.Skip("network namespace requires root")
	}

	if _, err := exec.LookPath("bird"); err != nil {
		t.Fatalf("bird binary not found in PATH: %v", err)
	}

	if _, err := exec.LookPath("birdc"); err != nil {
		t.Fatalf("birdc binary not found in PATH: %v", err)
	}

	childCtx, cancel := context.WithTimeout(t.Context(), birdTestChildTimeout)
	defer cancel()

	child := exec.CommandContext(childCtx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), childEnv+"=1")

	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated bird2 netns test failed: %v\n%s", err, output)
	}

	return false
}

func startBirdPeerEnv(t *testing.T, gracefulRestart bool) *birdPeerEnv {
	t.Helper()

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("lookup loopback: %v", err)
	}

	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("bring up loopback: %v", err)
	}

	runtime.LockOSThread()
	originalNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("get current netns: %v", err)
	}

	peerNS, err := netns.New()
	if err != nil {
		_ = originalNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("create peer netns: %v", err)
	}

	if err := netns.Set(originalNS); err != nil {
		_ = peerNS.Close()
		_ = originalNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("restore speaker netns: %v", err)
	}

	_ = originalNS.Close()
	runtime.UnlockOSThread()
	t.Cleanup(func() { _ = peerNS.Close() })

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: birdTestSpeakerDev},
		PeerName:  birdTestPeerDev,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("create veth pair: %v", err)
	}

	peerLink, err := netlink.LinkByName(birdTestPeerDev)
	if err != nil {
		t.Fatalf("lookup %s: %v", birdTestPeerDev, err)
	}

	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		t.Fatalf("move %s to peer netns: %v", birdTestPeerDev, err)
	}

	speakerHandle, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("open speaker netlink handle: %v", err)
	}
	t.Cleanup(speakerHandle.Delete)
	configureTestLink(t, speakerHandle, birdTestSpeakerDev, birdTestSpeakerCIDR)

	peerHandle, err := netlink.NewHandleAt(peerNS)
	if err != nil {
		t.Fatalf("open peer netlink handle: %v", err)
	}
	t.Cleanup(peerHandle.Delete)

	peerLo, err := peerHandle.LinkByName("lo")
	if err != nil {
		t.Fatalf("lookup peer loopback: %v", err)
	}

	if err := peerHandle.LinkSetUp(peerLo); err != nil {
		t.Fatalf("bring up peer loopback: %v", err)
	}

	configureTestLink(t, peerHandle, birdTestPeerDev, birdTestPeerCIDR)

	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "bird.conf")
	sockPath := filepath.Join(tmpDir, "bird.ctl")
	logPath := filepath.Join(tmpDir, "bird.log")

	grClause := ""
	if gracefulRestart {
		grClause = fmt.Sprintf(
			"    graceful restart on;\n    graceful restart time %d;\n",
			birdTestHoldSeconds,
		)
	}

	birdConf := fmt.Sprintf(
		`log "%s" all;
router id %s;

protocol device {
    scan time 1;
}

protocol direct {
    ipv4;
    interface "%s";
}

protocol static static_routes {
    ipv4;
    route %s blackhole;
}

protocol bfd bfd_ibgp {
    interface "%s" {
        min rx interval %d ms;
        min tx interval %d ms;
        multiplier %d;
    };
}

protocol bgp mwan_peer {
    local %s as %d;
    neighbor %s as %d;
    direct;
    hold time %d;
    keepalive time %d;
    bfd on;
%s    ipv4 {
        import all;
        export where proto = "static_routes";
    };
}
`,
		logPath,
		birdTestPeerAddr,
		birdTestPeerDev,
		birdTestAnnouncedCIDR,
		birdTestPeerDev,
		birdTestBFDMinRxMillis,
		birdTestBFDMinTxMillis,
		birdTestBFDMultiplier,
		birdTestPeerAddr,
		birdTestASN,
		birdTestSpeakerAddr,
		birdTestASN,
		birdTestHoldSeconds,
		birdTestKeepaliveSecs,
		grClause,
	)

	if err := os.WriteFile(confPath, []byte(birdConf), 0o600); err != nil {
		t.Fatalf("write bird.conf: %v", err)
	}

	daemonCtx, cancelDaemon := context.WithCancel(t.Context())
	cmd, err := startCmdInNetNS(daemonCtx, peerNS, "bird", "-f", "-c", confPath, "-s", sockPath)
	if err != nil {
		cancelDaemon()
		t.Fatalf("start bird: %v", err)
	}

	env := &birdPeerEnv{
		peerNS:       peerNS,
		peerHandle:   peerHandle,
		controlSock:  sockPath,
		birdCmd:      cmd,
		birdLogPath:  logPath,
		cancelDaemon: cancelDaemon,
	}

	t.Cleanup(func() {
		cancelDaemon()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	waitForCondition(
		t,
		birdTestEstablishWait,
		nil,
		"bird control socket ready",
		func() bool {
			_, err := os.Stat(sockPath)

			return err == nil
		},
	)

	return env
}

func configureTestLink(t *testing.T, handle *netlink.Handle, name, cidr string) {
	t.Helper()

	link, err := handle.LinkByName(name)
	if err != nil {
		t.Fatalf("lookup %s: %v", name, err)
	}

	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("parse %s: %v", cidr, err)
	}

	if err := handle.AddrAdd(link, addr); err != nil {
		t.Fatalf("add %s on %s: %v", cidr, name, err)
	}

	if err := handle.LinkSetUp(link); err != nil {
		t.Fatalf("bring up %s: %v", name, err)
	}
}

func startCmdInNetNS(
	ctx context.Context,
	ns netns.NsHandle,
	name string,
	args ...string,
) (*exec.Cmd, error) {
	done := make(chan struct{})
	var cmd *exec.Cmd
	var startErr error

	go func() {
		runtime.LockOSThread()
		// Keep this goroutine locked so the Go runtime discards the OS thread
		// after exit rather than reusing a thread bound to peerNS.
		defer close(done)

		if err := netns.Set(ns); err != nil {
			startErr = fmt.Errorf("enter peer netns: %w", err)

			return
		}

		cmd = exec.CommandContext(ctx, name, args...)
		startErr = cmd.Start()
	}()

	<-done

	return cmd, startErr
}

func (e *birdPeerEnv) birdc(t *testing.T, args ...string) string {
	t.Helper()

	cmdArgs := append([]string{"-s", e.controlSock}, args...)
	out, err := exec.CommandContext(t.Context(), "birdc", cmdArgs...).CombinedOutput()
	if err != nil {
		t.Fatalf("birdc %v failed: %v\n%s\nbird log:\n%s", args, err, out, e.birdLog())
	}

	return string(out)
}

func (e *birdPeerEnv) birdLog() string {
	data, err := os.ReadFile(e.birdLogPath)
	if err != nil {
		return fmt.Sprintf("(failed to read bird log: %v)", err)
	}

	return string(data)
}

func waitForCondition(
	t *testing.T,
	timeout time.Duration,
	wakeCh <-chan struct{},
	description string,
	check func() bool,
) {
	t.Helper()

	if check() {
		return
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	ticker := time.NewTicker(birdTestPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-deadline.C:
			t.Fatalf("timed out after %s waiting for %s", timeout, description)
		case <-wakeCh:
			if check() {
				return
			}
		case <-ticker.C:
			if check() {
				return
			}
		}
	}
}

func newBirdTestSpeaker(gracefulRestart bool, alerts notify.Notifier) *bgp.Speaker {
	cfg := bgp.Config{
		Enabled:          true,
		ASN:              birdTestASN,
		RouterID:         birdTestSpeakerAddr,
		KeepaliveSeconds: birdTestKeepaliveSecs,
		HoldSeconds:      birdTestHoldSeconds,
		ListenPort:       179,
		Announce: bgp.AnnounceConfig{
			IPv4: []string{"0.0.0.0/0"},
		},
		Neighbors: []bgp.NeighborConfig{
			{
				Address:   birdTestPeerAddr,
				Interface: birdTestSpeakerDev,
				BFD: &bfd.Timers{
					MinTxMillis: birdTestBFDMinTxMillis,
					MinRxMillis: birdTestBFDMinRxMillis,
					Multiplier:  birdTestBFDMultiplier,
				},
			},
		},
	}
	if gracefulRestart {
		cfg.GracefulRestart = bgp.GracefulRestartConfig{
			Enabled:             true,
			RestartTime:         birdTestHoldSeconds,
			NotificationEnabled: true,
		}
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	return bgp.NewSpeaker(
		cfg,
		log,
		bgp.SpeakerDependencies{
			Speaker: gobgp.NewSpeaker(log),
			Alerts:  alerts,
			Clock:   bgp.SystemClock{},
		},
	)
}

func waitEstablishedAndBFDUp(
	t *testing.T,
	speaker *bgp.Speaker,
	env *birdPeerEnv,
) {
	t.Helper()

	var lastPeers []bgp.PeerState
	var lastErr error
	deadline := time.NewTimer(birdTestEstablishWait)
	defer deadline.Stop()
	ticker := time.NewTicker(birdTestPollInterval)
	defer ticker.Stop()

	for {
		status, err := speaker.Status(t.Context())
		peers := status.Peers
		lastPeers, lastErr = peers, err
		if err == nil && len(peers) == 1 && peers[0].Established &&
			peers[0].BFDConfigured && peers[0].BFDState == "UP" {
			break
		}

		select {
		case <-deadline.C:
			t.Fatalf(
				"timed out waiting for speaker BGP ESTABLISHED and BFD UP\npeers=%+v err=%v\nbird protocols:\n%s\nbird bfd:\n%s\nbird log:\n%s",
				lastPeers,
				lastErr,
				env.birdc(t, "show", "protocols", "all"),
				env.birdc(t, "show", "bfd", "sessions"),
				env.birdLog(),
			)
		case <-ticker.C:
		}
	}

	waitForCondition(
		t,
		birdTestEstablishWait,
		nil,
		"birdc BFD session Up",
		func() bool {
			out := env.birdc(t, "show", "bfd", "sessions")

			return strings.Contains(out, birdTestSpeakerAddr) && strings.Contains(out, "Up")
		},
	)
}

func TestIBGPBFDBird2LinkFailureDetection(t *testing.T) {
	if !runIsolatedBirdNetnsChild(t, "MWAN_IBGP_BFD_BIRD2_FAIL_CHILD") {
		return
	}

	env := startBirdPeerEnv(t, false)
	alerts := newSignalBFDNotifier()
	speaker := newBirdTestSpeaker(false, alerts)
	sink := newSignalRouteSink()
	speaker.SetRouteSink(sink)

	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("speaker.Start: %v", err)
	}
	t.Cleanup(func() {
		_ = speaker.Stop(context.Background(), false)
	})

	waitEstablishedAndBFDUp(t, speaker, env)

	announcedPrefix := netip.MustParsePrefix(birdTestAnnouncedCIDR)
	waitForCondition(
		t,
		birdTestEstablishWait,
		sink.ch,
		"speaker to learn BIRD announced route "+birdTestAnnouncedCIDR,
		func() bool {
			return sink.hasPrefix(announcedPrefix)
		},
	)

	if alerts.Active(bgp.AlertKindIBGPBFDDown, birdTestPeerAddr) {
		t.Fatalf("unexpected active %s alert while BFD is UP", bgp.AlertKindIBGPBFDDown)
	}

	peerLink, err := env.peerHandle.LinkByName(birdTestPeerDev)
	if err != nil {
		t.Fatalf("lookup %s in peer netns: %v", birdTestPeerDev, err)
	}

	dropStart := time.Now()
	if err := env.peerHandle.LinkSetDown(peerLink); err != nil {
		t.Fatalf("set %s down: %v", birdTestPeerDev, err)
	}

	waitForCondition(
		t,
		birdTestFastFailWait,
		sink.ch,
		"fast BFD route withdrawal of "+birdTestAnnouncedCIDR,
		func() bool {
			return !sink.hasPrefix(announcedPrefix)
		},
	)

	waitForCondition(
		t,
		birdTestFastFailWait,
		alerts.ch,
		"ibgp_bfd_down alert activation",
		func() bool {
			return alerts.Active(bgp.AlertKindIBGPBFDDown, birdTestPeerAddr)
		},
	)

	elapsed := time.Since(dropStart)
	t.Logf(
		"BFD link-down detected and route withdrawn in %s (BGP hold time %ds)",
		elapsed,
		birdTestHoldSeconds,
	)

	status, err := speaker.Status(t.Context())
	peers := status.Peers
	if err != nil {
		t.Fatalf("speaker.Peers after link down: %v", err)
	}

	if len(peers) != 1 {
		t.Fatalf("speaker.Peers count = %d, want 1", len(peers))
	}

	if peers[0].BFDState == "UP" {
		t.Fatalf("peer BFD state remained UP after %s went down", birdTestPeerDev)
	}
}

func TestIBGPBFDBird2GracefulStopAdminDown(t *testing.T) {
	if !runIsolatedBirdNetnsChild(t, "MWAN_IBGP_BFD_BIRD2_STOP_CHILD") {
		return
	}

	env := startBirdPeerEnv(t, true)
	alerts := newSignalBFDNotifier()
	speaker := newBirdTestSpeaker(true, alerts)

	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("speaker.Start: %v", err)
	}

	waitEstablishedAndBFDUp(t, speaker, env)

	waitForCondition(
		t,
		birdTestEstablishWait,
		nil,
		"bird to learn speaker default route 0.0.0.0/0",
		func() bool {
			out := env.birdc(t, "show", "route")

			return strings.Contains(out, "0.0.0.0/0")
		},
	)

	if err := speaker.Stop(t.Context(), true); err != nil {
		t.Fatalf("speaker.Stop: %v", err)
	}

	waitForCondition(
		t,
		birdTestFastFailWait,
		nil,
		"bird to observe speaker graceful stop on mwan_peer",
		func() bool {
			protoOut := env.birdc(t, "show", "protocols", "mwan_peer")

			return !strings.Contains(protoOut, "Established")
		},
	)

	routeOut := env.birdc(t, "show", "route")
	if !strings.Contains(routeOut, "0.0.0.0/0") {
		t.Fatalf(
			"bird dropped 0.0.0.0/0 after graceful Speaker.Stop (BFD AdminDown expected):\nroute:\n%s\nbfd:\n%s\nbird log:\n%s",
			routeOut,
			env.birdc(t, "show", "bfd", "sessions"),
			env.birdLog(),
		)
	}
}
