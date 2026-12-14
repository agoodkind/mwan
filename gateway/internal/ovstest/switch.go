//go:build linux && netns

// Package ovstest runs Open vSwitch packet and reconciliation tests inside
// private Linux network namespaces. Each test receives its own OVS run
// directory, OVSDB server, and ovs-vswitchd daemon so tests in different
// packages can run in parallel without interfering with each other.
//
//	ovstest.Run(t, func(t *testing.T, ovs *ovstest.Switch) {
//		socket := ovs.DatabaseSocket
//		bridge := ovs.ManagementSocket("br-test")
//		_ = socket
//		_ = bridge
//	})
package ovstest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	childEnv       = "MWAN_OVSTEST_CHILD"
	ovsSchemaPath  = "/usr/share/openvswitch/vswitch.ovsschema"
	ovsReadyLimit  = 5 * time.Second
	ovsReadyPoll   = 10 * time.Millisecond
	ovsCommandWait = "--timeout=5"
)

// Switch describes one isolated Open vSwitch instance started by Run.
//
// Each Switch owns a temporary run directory, an OVSDB database file, an
// ovsdb-server process, and an ovs-vswitchd process inside the test's private
// network namespace.
//
//	socket := ovs.DatabaseSocket
//	mgmt := ovs.ManagementSocket("br-mwan")
type Switch struct {
	Dir            string
	DatabaseSocket string

	dbPath     string
	stopDB     func() error
	stopSwitch func() error
}

// Run executes body inside a child test process that owns a private network
// namespace and a private Open vSwitch instance.
//
// The parent test process re-executes the compiled test binary for the current
// test with unix.CLONE_NEWNET and MWAN_OVSTEST_CHILD=1. The child brings up
// loopback, prepares /etc/systemd/network and /var/lib/mwan, starts
// ovsdb-server and ovs-vswitchd in a temporary directory, runs body, and stops
// both daemons during cleanup.
//
//	func TestExample(t *testing.T) {
//		ovstest.Run(t, func(t *testing.T, ovs *ovstest.Switch) {
//			_ = ovs.DatabaseSocket
//		})
//	}
func Run(t *testing.T, body func(t *testing.T, ovs *Switch)) {
	t.Helper()

	if os.Getenv(childEnv) != "1" {
		runChild(t)

		return
	}

	bringUpLoopback(t)
	prepareHostDirs(t)

	dir, err := os.MkdirTemp("", "mwan-ovs-")
	if err != nil {
		t.Fatalf("create OVS run directory: %v", err)
	}

	t.Cleanup(func() {
		if removeErr := os.RemoveAll(dir); removeErr != nil {
			t.Errorf("remove OVS run directory %s: %v", dir, removeErr)
		}
	})

	t.Setenv("OVS_RUNDIR", dir)

	sw := &Switch{
		Dir:            dir,
		DatabaseSocket: filepath.Join(dir, "db.sock"),
		dbPath:         filepath.Join(dir, "conf.db"),
		stopDB:         nil,
		stopSwitch:     nil,
	}

	runCommand(t, "ovsdb-tool", "create", sw.dbPath, ovsSchemaPath)
	t.Cleanup(func() {
		sw.stopSwitchIfRunning(t)
		sw.stopDatabaseIfRunning(t)
	})

	sw.StartDatabase(t)
	sw.StartSwitch(t)

	body(t, sw)
}

// ManagementSocket returns the OpenFlow management socket path for bridge
// inside this Switch run directory.
//
// Open vSwitch creates one <bridge>.mgmt socket under OVS_RUNDIR for each
// configured bridge.
//
//	bridgeSocket := "unix:" + ovs.ManagementSocket("br-hc")
func (s *Switch) ManagementSocket(bridge string) string {
	return filepath.Join(s.Dir, bridge+".mgmt")
}

// StartDatabase starts ovsdb-server for this Switch and runs ovs-vsctl init.
//
// Callers use StartDatabase after StopDatabase to test recovery from a full
// OVSDB and switch restart.
//
//	ovs.StopSwitch(t)
//	ovs.StopDatabase(t)
//	ovs.StartDatabase(t)
//	ovs.StartSwitch(t)
func (s *Switch) StartDatabase(t *testing.T) {
	t.Helper()

	if s.stopDB != nil {
		t.Fatal("ovsdb-server is already running")
	}

	pidfile := filepath.Join(s.Dir, "ovsdb-server.pid")
	s.stopDB = startOVSTestDaemon(
		t,
		"ovsdb-server",
		func(ctx context.Context) error {
			output, err := exec.CommandContext(
				ctx,
				"ovs-vsctl",
				"--retry",
				ovsCommandWait,
				"--db=unix:"+s.DatabaseSocket,
				"--no-wait",
				"init",
			).CombinedOutput()
			if err != nil {
				return fmt.Errorf("ovs-vsctl init: %w: %s", err, output)
			}

			return nil
		},
		"--remote=punix:"+s.DatabaseSocket,
		"--pidfile="+pidfile,
		s.dbPath,
	)
}

// StopDatabase stops ovsdb-server and waits for the process to exit.
//
// Call StopSwitch before StopDatabase when restarting both OVS daemons.
//
//	ovs.StopSwitch(t)
//	ovs.StopDatabase(t)
func (s *Switch) StopDatabase(t *testing.T) {
	t.Helper()

	if s.stopDB == nil {
		t.Fatal("ovsdb-server is not running")
	}

	stop := s.stopDB
	s.stopDB = nil
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// StartSwitch starts ovs-vswitchd against this Switch database socket and
// waits until its unixctl socket responds.
//
// Callers use StartSwitch after StopSwitch to verify that mwan detects a
// switch restart and restores OpenFlow rules.
//
//	ovs.StopSwitch(t)
//	ovs.StartSwitch(t)
func (s *Switch) StartSwitch(t *testing.T) {
	t.Helper()

	if s.stopSwitch != nil {
		t.Fatal("ovs-vswitchd is already running")
	}

	pidfile := filepath.Join(s.Dir, "ovs-vswitchd.pid")
	s.stopSwitch = startOVSTestDaemon(
		t,
		"ovs-vswitchd",
		func(ctx context.Context) error {
			if err := waitForControl(ctx, "ovs-vswitchd"); err != nil {
				return err
			}

			output, err := exec.CommandContext(
				ctx,
				"ovs-vsctl",
				ovsCommandWait,
				"--db=unix:"+s.DatabaseSocket,
				"wait-until",
				"Open_vSwitch",
				".",
				"datapath_types!=[]",
			).CombinedOutput()
			if err != nil {
				return fmt.Errorf("wait for OVS datapath types: %w: %s", err, output)
			}

			return nil
		},
		"--pidfile="+pidfile,
		"unix:"+s.DatabaseSocket,
	)
}

// StopSwitch stops ovs-vswitchd and waits for the process to exit.
//
// StopSwitch sends an exit command over ovs-appctl so the daemon closes its
// management sockets cleanly before returning.
//
//	ovs.StopSwitch(t)
//	ovs.StartSwitch(t)
func (s *Switch) StopSwitch(t *testing.T) {
	t.Helper()

	if s.stopSwitch == nil {
		t.Fatal("ovs-vswitchd is not running")
	}

	stop := s.stopSwitch
	s.stopSwitch = nil
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

func (s *Switch) stopSwitchIfRunning(t *testing.T) {
	t.Helper()

	if s.stopSwitch == nil {
		return
	}

	stop := s.stopSwitch
	s.stopSwitch = nil
	if err := stop(); err != nil {
		t.Error(err)
	}
}

func (s *Switch) stopDatabaseIfRunning(t *testing.T) {
	t.Helper()

	if s.stopDB == nil {
		return
	}

	stop := s.stopDB
	s.stopDB = nil
	if err := stop(); err != nil {
		t.Error(err)
	}
}

func runChild(t *testing.T) {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("network namespace requires root")
	}

	parts := strings.Split(t.Name(), "/")
	for index, part := range parts {
		parts[index] = "^" + regexp.QuoteMeta(part) + "$"
	}

	pattern := strings.Join(parts, "/")
	child := exec.CommandContext(
		t.Context(),
		os.Args[0],
		"-test.run="+pattern,
		"-test.v",
		"-test.count=1",
	)
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), childEnv+"=1")
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated OVS test %s: %v\n%s", t.Name(), err, output)
	}
}

func bringUpLoopback(t *testing.T) {
	t.Helper()

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("look up loopback link: %v", err)
	}

	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("bring up loopback link: %v", err)
	}
}

func prepareHostDirs(t *testing.T) {
	t.Helper()

	for _, dir := range []string{"/etc/systemd/network", "/var/lib/mwan"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
}

func runCommand(t *testing.T, name string, args ...string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), ovsReadyLimit)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, output)
	}

	return string(output)
}

func startOVSTestDaemon(
	t *testing.T,
	name string,
	ready func(context.Context) error,
	args ...string,
) func() error {
	t.Helper()

	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = t.Output(), t.Output()
	stop, err := startDaemonWithLimit(t.Context(), ovsReadyLimit, name, cmd, ready)
	if err != nil {
		t.Fatalf("start %s: %v", name, err)
	}

	return stop
}

func startDaemonWithLimit(
	parent context.Context,
	limit time.Duration,
	name string,
	cmd *exec.Cmd,
	ready func(context.Context) error,
) (func() error, error) {
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("launch %s: %w", name, err)
	}

	startupCtx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	readyErr := make(chan error, 1)
	go func() {
		readyErr <- ready(startupCtx)
	}()

	var err error
	select {
	case err = <-readyErr:
	case <-startupCtx.Done():
		err = startupCtx.Err()
	}

	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()

		return nil, fmt.Errorf("ready check for %s: %w", name, err)
	}

	stopped := false

	return func() error {
		if stopped {
			return nil
		}

		stopped = true
		stopCtx, stopCancel := context.WithTimeout(context.Background(), ovsReadyLimit)
		defer stopCancel()
		stop := exec.CommandContext(
			stopCtx,
			"ovs-appctl",
			ovsCommandWait,
			"-t",
			name,
			"exit",
		)
		if output, stopErr := stop.CombinedOutput(); stopErr != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()

			return fmt.Errorf("stop %s: %w: %s", name, stopErr, output)
		}

		if waitErr := cmd.Wait(); waitErr != nil {
			return fmt.Errorf("wait for %s: %w", name, waitErr)
		}

		return nil
	}, nil
}

func waitForControl(ctx context.Context, control string) error {
	poll := time.NewTicker(ovsReadyPoll)
	defer poll.Stop()

	var lastOutput string
	var lastErr error

	for {
		output, err := exec.CommandContext(
			ctx,
			"ovs-appctl",
			ovsCommandWait,
			"-t",
			control,
			"version",
		).CombinedOutput()
		if err == nil {
			return nil
		}

		lastOutput = string(output)
		lastErr = err

		select {
		case <-ctx.Done():
			return fmt.Errorf(
				"ovs-vswitchd control socket %s did not respond: %w (%v: %s)",
				control,
				ctx.Err(),
				lastErr,
				lastOutput,
			)
		case <-poll.C:
		}
	}
}
