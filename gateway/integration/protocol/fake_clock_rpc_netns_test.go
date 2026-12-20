//go:build linux && protocol

package protocol_test

// These helpers expose a Fake clock inside a RunIfMgr child daemon over a Unix
// domain socket so DHCPv4 protocol tests can advance lease timers without
// waiting for real time.
//
// For example, a protocol test starts a daemon with startDHCPFakeClockDaemon,
// waits for the client to park on its T1 timer with WaitForTimer, and calls
// Set with the T1 deadline to trigger the unicast renewal packet immediately.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"goodkind.io/mwan/gateway/integration/internal/testenv"
	internalclock "goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/commandline"
	"goodkind.io/mwan/gateway/internal/commandline/commandopts"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/netif"
)

const (
	dhcpFakeClockDaemonConfigEnv  = "MWAN_DHCP_FAKE_CLOCK_DAEMON_CONFIG"
	dhcpFakeClockSocketEnv        = "MWAN_DHCP_FAKE_CLOCK_SOCKET"
	dhcpFakeClockRestartWindowEnv = "MWAN_DHCP_FAKE_CLOCK_RESTART_WINDOW"
	dhcpFakeClockDefaultTimeout   = 10 * time.Second
)

type fakeClockRequest struct {
	Op        string        `json:"op"`
	Delta     time.Duration `json:"delta,omitempty"`
	Target    time.Time     `json:"target,omitempty"`
	TimeoutMs int64         `json:"timeout_ms,omitempty"`
}

type fakeClockResponse struct {
	Now      time.Time `json:"now"`
	Deadline time.Time `json:"deadline"`
	Err      string    `json:"err,omitempty"`
}

type fakeClockClient struct {
	socketPath string
	daemon     *testenv.RuntimeDaemon
}

func startDHCPFakeClockDaemon(
	t *testing.T,
	root string,
	configPath string,
	restartWindow time.Duration,
) (*testenv.RuntimeDaemon, *fakeClockClient) {
	t.Helper()

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatalf("create fake clock directory watcher: %v", err)
	}
	defer func() { _ = watcher.Close() }()
	if err := watcher.Add(root); err != nil {
		t.Fatalf("watch fake clock directory %s: %v", root, err)
	}

	socketPath := filepath.Join(root, "fake-clock.sock")
	env := []string{
		dhcpFakeClockDaemonConfigEnv + "=" + configPath,
		dhcpFakeClockSocketEnv + "=" + socketPath,
	}
	if restartWindow > 0 {
		env = append(env, dhcpFakeClockRestartWindowEnv+"="+restartWindow.String())
	}

	daemon := testenv.StartRuntimeDaemonProcess(
		t,
		os.Args[0],
		filepath.Join(root, "dhcpv4.log"),
		env,
		"-test.run=^"+t.Name()+"$",
	)

	client := &fakeClockClient{
		socketPath: socketPath,
		daemon:     daemon,
	}
	client.waitReady(t, watcher)

	return daemon, client
}

func runDHCPFakeClockDaemon(t *testing.T, configPath string) {
	t.Helper()

	socketPath := os.Getenv(dhcpFakeClockSocketEnv)
	if socketPath == "" {
		t.Fatal("The fake clock daemon did not receive a Unix socket path.")
	}

	var restartWindow time.Duration
	if raw := os.Getenv(dhcpFakeClockRestartWindowEnv); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			t.Fatalf("parse restart window %q: %v", raw, err)
		}
		restartWindow = parsed
	}

	settings, err := config.LoadPath(configPath)
	if err != nil {
		t.Fatal(err)
	}

	fake := internalclock.NewFake(time.Now().UTC())
	stopServer := startFakeClockRPCServer(t, socketPath, fake)
	defer stopServer()

	startClient := func(
		ctx context.Context,
		log *slog.Logger,
		clientConfig netif.DHCPConfig,
	) *netif.DHCPClient {
		if restartWindow > 0 {
			clientConfig.RestartWindow = restartWindow
		} else {
			clientConfig.RestartWindow = 5 * time.Second
		}
		clientConfig.RequestTimeout = 2 * time.Second
		clientConfig.DiscoverTimeout = 2 * time.Second
		clientConfig.RenewTimeout = 2 * time.Second
		clientConfig.InitialBackoff = time.Second
		clientConfig.MaxBackoff = 2 * time.Second

		return netif.StartDHCPClientWithClock(ctx, log, clientConfig, fake)
	}

	if err := commandline.RunIfMgr(
		t.Context(),
		settings,
		commandopts.Ifmgr{Role: "wan", Debug: true},
		os.Stderr,
		startClient,
		nil,
	); err != nil {
		t.Fatal(err)
	}
}

func startFakeClockRPCServer(
	t *testing.T,
	socketPath string,
	fake *internalclock.Fake,
) func() {
	t.Helper()

	readyPath := socketPath + ".ready"
	_ = os.Remove(readyPath)
	_ = os.Remove(socketPath)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen fake clock socket %s: %v", socketPath, err)
	}
	if err := os.WriteFile(readyPath, []byte("ready"), 0o600); err != nil {
		_ = listener.Close()
		t.Fatalf("write fake clock ready marker %s: %v", readyPath, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		defer close(done)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				if errors.Is(acceptErr, net.ErrClosed) {
					return
				}
				continue
			}

			go serveFakeClockConn(ctx, conn, fake)
		}
	}()

	return func() {
		cancel()
		_ = listener.Close()
		<-done
		_ = os.Remove(readyPath)
		_ = os.Remove(socketPath)
	}
}

func serveFakeClockConn(ctx context.Context, conn net.Conn, fake *internalclock.Fake) {
	defer func() { _ = conn.Close() }()

	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}

	var req fakeClockRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		writeFakeClockResponse(conn, fakeClockResponse{Err: err.Error()})
		return
	}

	var resp fakeClockResponse
	switch req.Op {
	case "now":
		resp.Now = fake.Now()
	case "advance":
		fake.Advance(req.Delta)
		resp.Now = fake.Now()
	case "set":
		fake.Set(req.Target)
		resp.Now = fake.Now()
	case "wait_timer":
		timeout := dhcpFakeClockDefaultTimeout
		if req.TimeoutMs > 0 {
			timeout = time.Duration(req.TimeoutMs) * time.Millisecond
		}
		waitCtx, cancel := context.WithTimeout(ctx, timeout)
		var (
			deadline time.Time
			err      error
		)
		if req.Target.IsZero() {
			deadline, err = fake.WaitForTimer(waitCtx)
		} else {
			deadline, err = fake.WaitForTimerAtLeast(waitCtx, req.Target)
		}
		cancel()
		resp.Now = fake.Now()
		resp.Deadline = deadline
		if err != nil {
			resp.Err = err.Error()
		}
	default:
		resp.Err = "unknown fake clock op: " + req.Op
	}

	writeFakeClockResponse(conn, resp)
}

func writeFakeClockResponse(conn net.Conn, resp fakeClockResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	data = append(data, '\n')
	_, _ = conn.Write(data)
}

func (c *fakeClockClient) waitReady(t *testing.T, watcher *fsnotify.Watcher) {
	t.Helper()

	readyPath := c.socketPath + ".ready"
	waitCtx, cancel := context.WithTimeout(t.Context(), dhcpFakeClockDefaultTimeout)
	defer cancel()

	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		testenv.AssertRuntimeDaemonRunning(t, c.daemon)
		select {
		case <-watcher.Events:
		case err := <-watcher.Errors:
			t.Fatalf("watch fake clock directory: %v", err)
		case <-waitCtx.Done():
			t.Fatalf(
				"The fake clock RPC socket %s did not become ready. Daemon log: %s",
				c.socketPath,
				testenv.RuntimeLogTail(t, c.daemon, 30),
			)
		}
	}

	conn, err := net.DialTimeout("unix", c.socketPath, dhcpFakeClockDefaultTimeout)
	if err != nil {
		t.Fatalf(
			"verify fake clock socket %s: %v. Daemon log: %s",
			c.socketPath,
			err,
			testenv.RuntimeLogTail(t, c.daemon, 30),
		)
	}
	_ = conn.Close()
}

func (c *fakeClockClient) call(t *testing.T, req fakeClockRequest) fakeClockResponse {
	t.Helper()

	conn, err := net.DialTimeout("unix", c.socketPath, dhcpFakeClockDefaultTimeout)
	if err != nil {
		t.Fatalf(
			"dial fake clock socket %s: %v. Daemon log: %s",
			c.socketPath,
			err,
			testenv.RuntimeLogTail(t, c.daemon, 30),
		)
	}
	defer func() { _ = conn.Close() }()

	ioTimeout := dhcpFakeClockDefaultTimeout + 5*time.Second
	if req.TimeoutMs > 0 {
		ioTimeout = time.Duration(req.TimeoutMs)*time.Millisecond + 5*time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		t.Fatalf("set fake clock socket deadline: %v", err)
	}

	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal fake clock request: %v", err)
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write fake clock request: %v", err)
	}

	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		t.Fatalf(
			"read fake clock response failed: %v. Daemon log: %s",
			scanner.Err(),
			testenv.RuntimeLogTail(t, c.daemon, 30),
		)
	}

	var resp fakeClockResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal fake clock response: %v", err)
	}
	if resp.Err != "" {
		t.Fatalf(
			"fake clock RPC %q failed: %s. Daemon log: %s",
			req.Op,
			resp.Err,
			testenv.RuntimeLogTail(t, c.daemon, 30),
		)
	}

	return resp
}

func (c *fakeClockClient) Now(t *testing.T) time.Time {
	t.Helper()
	return c.call(t, fakeClockRequest{Op: "now"}).Now
}

func (c *fakeClockClient) Advance(t *testing.T, delta time.Duration) time.Time {
	t.Helper()
	return c.call(t, fakeClockRequest{Op: "advance", Delta: delta}).Now
}

func (c *fakeClockClient) Set(t *testing.T, target time.Time) time.Time {
	t.Helper()
	return c.call(t, fakeClockRequest{Op: "set", Target: target}).Now
}

func (c *fakeClockClient) WaitForTimer(t *testing.T, timeout time.Duration) time.Time {
	t.Helper()
	return c.call(
		t,
		fakeClockRequest{Op: "wait_timer", TimeoutMs: timeout.Milliseconds()},
	).Deadline
}

func (c *fakeClockClient) WaitForTimerAtLeast(
	t *testing.T,
	minDeadline time.Time,
	timeout time.Duration,
) time.Time {
	t.Helper()
	return c.call(
		t,
		fakeClockRequest{
			Op:        "wait_timer",
			Target:    minDeadline,
			TimeoutMs: timeout.Milliseconds(),
		},
	).Deadline
}
