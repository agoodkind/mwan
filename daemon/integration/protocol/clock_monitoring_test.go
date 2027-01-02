//go:build protocol

package protocol_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/observation"
	probebackend "goodkind.io/mwan/daemon/internal/backends/probe"
)

func TestObservationExecutorRuntime(t *testing.T) {
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	machineID := "runtime-observation-machine"
	machineIDPath := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(machineIDPath, []byte(machineID), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, family := range []observation.Family{observation.FamilyIPv4, observation.FamilyIPv6} {
		t.Run(
			string(family),
			func(t *testing.T) {
				t.Parallel()
				network, address := "tcp4", "127.0.0.1:0"
				if family == observation.FamilyIPv6 {
					network, address = "tcp6", "[::1]:0"
				}
				listener, err := net.Listen(network, address)
				if err != nil {
					t.Fatal(err)
				}
				server := httptest.NewUnstartedServer(
					http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
						if request.URL.Path == "/timeout" {
							<-request.Context().Done()
							return
						}
						if request.URL.Path == "/fail" {
							writer.WriteHeader(http.StatusServiceUnavailable)
							return
						}
						_, _ = writer.Write([]byte("healthy"))
					}),
				)
				server.Listener = listener
				server.Start()
				defer server.Close()
				source := listener.Addr().(*net.TCPAddr).AddrPort().Addr().Unmap()
				spec := observation.CheckSpec{
					ID:        "downstream-application",
					Dimension: observation.DimensionDownstreamApplication,
					Operation: observation.OperationHTTP,
					Observer: observation.Endpoint{
						Kind:      observation.EndpointLocal,
						MachineID: machineID,
					},
					Family:             family,
					Source:             source,
					Target:             server.URL,
					TimeoutSeconds:     2,
					MaxAgeSeconds:      30,
					ExpectedHTTPStatus: []int{http.StatusOK},
					ExpectedBody:       "healthy",
				}
				exerciseContinuousObservation(t, binary, machineIDPath, spec)
				passed := runLocalObservation(t, machineIDPath, spec)
				if !observation.RequiredPassed(spec, passed, time.Now()) ||
					passed.Path.Source != source ||
					passed.Path.Interface != "lo" {
					t.Fatalf("source-bound application reply did not pass: %+v", passed)
				}
				spec.Target = server.URL + "/fail"
				failed := runLocalObservation(t, machineIDPath, spec)
				if failed.Availability != observation.AvailabilityComplete ||
					failed.Outcome != observation.OutcomeFail ||
					failed.HTTPStatus != http.StatusServiceUnavailable {
					t.Fatalf("unhealthy application response did not fail: %+v", failed)
				}
				spec.Target = server.URL + "/timeout"
				timedOut := runLocalObservation(t, machineIDPath, spec)
				if timedOut.Availability != observation.AvailabilityComplete ||
					timedOut.Outcome != observation.OutcomeFail ||
					timedOut.Reason != "target reply timed out" {
					t.Fatalf("target timeout became missing observation: %+v", timedOut)
				}
				spec.Observer.MachineID = "another-machine"
				missing := runLocalObservation(t, machineIDPath, spec)
				if missing.Availability != observation.AvailabilityError ||
					missing.Outcome != observation.OutcomeUnknown {
					t.Fatalf("wrong observer identity became application failure: %+v", missing)
				}
				spec.Observer.MachineID = machineID
				spec.Operation, spec.Dimension, spec.Target = observation.OperationPing, observation.DimensionPingPath, source.String()
				spec.ExpectedHTTPStatus, spec.ExpectedBody = nil, ""
				ping := runLocalObservation(t, machineIDPath, spec)
				if !observation.RequiredPassed(
					spec,
					ping,
					time.Now(),
				) || ping.Path.Source != source ||
					ping.Path.Destination != source {
					t.Fatalf("ICMP reply omitted its actual source: %+v", ping)
				}
				if observation.RequiredPassed(spec, ping, ping.ObservedAt.Add(31*time.Second)) {
					t.Fatal("expired observation passed acceptance")
				}
			},
		)
	}
}

func exerciseContinuousObservation(
	t *testing.T,
	binary string,
	machineIDPath string,
	original observation.CheckSpec,
) {
	t.Helper()
	var failing atomic.Bool
	server := httptest.NewServer(
		http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/slow" {
				<-request.Context().Done()
				return
			}
			if failing.Load() {
				writer.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = writer.Write([]byte("healthy"))
		}),
	)
	defer server.Close()
	if original.Family == observation.FamilyIPv6 {
		server.Close()
		server = httptest.NewUnstartedServer(server.Config.Handler)
		listener, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		server.Listener = listener
		server.Start()
		defer server.Close()
	}
	source := server.Listener.Addr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	fast := original
	fast.ID, fast.Target, fast.Source = "inbound", server.URL, source
	fast.Dimension = observation.DimensionInboundApplication
	slow := fast
	slow.ID, slow.Target, slow.TimeoutSeconds = "slow-downstream", server.URL+"/slow", 3
	slow.Dimension = observation.DimensionDownstreamApplication
	unknown := fast
	unknown.ID, unknown.Observer.MachineID = "unavailable-observer", "another-machine"
	settings := observation.ContinuousSettings{
		Runtime: observation.RuntimeConfig{
			MachineIDPath: machineIDPath,
			ProbeBinary:   binary,
			Backend:       probebackend.NewObservationBackend(testenv.RouteLookupFunc()),
		},
		Checks: []observation.ScheduledCheck{
			{Check: fast, IntervalSeconds: 1},
			{Check: slow, IntervalSeconds: 1},
			{Check: unknown, IntervalSeconds: 1},
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	results := make(chan observation.Result, 64)
	type completion struct {
		summary observation.Summary
		err     error
	}
	done := make(chan completion, 1)
	go func() {
		summary, err := observation.RunContinuous(
			ctx,
			settings,
			notify.NullNotifier{},
			slog.Default(),
			func(_ observation.CheckSpec, result observation.Result) error {
				results <- result
				return nil
			},
		)
		done <- completion{summary: summary, err: err}
	}()
	fastPasses := 0
	unknownSeen, slowSeen := false, false
	await := func(outcome observation.Outcome) {
		timer := time.NewTimer(8 * time.Second)
		defer timer.Stop()
		for {
			select {
			case result := <-results:
				if result.CheckID == unknown.ID {
					unknownSeen = true
					if result.Outcome != observation.OutcomeUnknown {
						t.Fatalf("observer failure became target health: %+v", result)
					}
				}
				if result.CheckID == slow.ID {
					slowSeen = true
				}
				if result.CheckID == fast.ID && result.Outcome == observation.OutcomePass {
					fastPasses++
				}
				if result.CheckID == fast.ID && result.Outcome == outcome {
					if fastPasses == 2 && slowSeen {
						t.Fatal("slow check delayed independent application checks")
					}
					return
				}
			case <-timer.C:
				t.Fatalf("continuous application verdict %s did not arrive", outcome)
			case completed := <-done:
				t.Fatalf("continuous observations stopped early: %v", completed.err)
			case <-ctx.Done():
				t.Fatalf("continuous observations stopped early: %v", ctx.Err())
			}
		}
	}
	await(observation.OutcomePass)
	await(observation.OutcomePass)
	failing.Store(true)
	await(observation.OutcomeFail)
	failing.Store(false)
	await(observation.OutcomePass)
	if !unknownSeen {
		t.Fatal("required unavailable observer was omitted")
	}
	cancel()
	completed := <-done
	if completed.err != nil {
		t.Fatalf("continuous observations: %v", completed.err)
	}
	counts := completed.summary.Checks[fast.ID]
	if counts.Pass < 3 || counts.Fail == 0 || counts.Failures == 0 || counts.Recoveries == 0 ||
		completed.summary.Checks[unknown.ID].Unknown == 0 {
		t.Fatalf(
			"summary omitted application failure, recovery, or unknown evidence: %+v",
			completed.summary,
		)
	}
}

func runLocalObservation(
	t *testing.T,
	machineIDPath string,
	spec observation.CheckSpec,
) observation.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	executor := observation.NewExecutor(
		observation.RuntimeConfig{
			MachineIDPath: machineIDPath,
			Backend:       probebackend.NewObservationBackend(testenv.RouteLookupFunc()),
		},
		nil,
	)
	result := executor.Run(ctx, spec)
	if result.Path.Source.IsValid() &&
		result.Path.Source.Is4() != (spec.Family == observation.FamilyIPv4) {
		t.Fatalf("observed source has the wrong family: %s", result.Path.Source)
	}
	return result
}

const (
	protocolRunnerChildEnv  = "MWAN_PROTOCOL_RUNNER_CHILD"
	protocolRunnerBinaryEnv = "MWAN_PROTOCOL_RUNNER_BINARY"
)

func TestProtocolRunnerBootstrap(t *testing.T) {
	if os.Getenv(protocolRunnerChildEnv) == "1" {
		runProtocolRunnerBootstrap(t)
		return
	}
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestProtocolRunnerBootstrap$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		protocolRunnerChildEnv+"=1",
		protocolRunnerBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated protocol runner: %v: %s", err, output)
	}
}

func runProtocolRunnerBootstrap(t *testing.T) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root := t.TempDir()
	networkDir := filepath.Join(root, "mwan")
	if err := os.MkdirAll(networkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := []byte(
		`"name": "enwan0",
        "type": "iana-if-type:other"`,
	)
	typed := []byte(
		`"name": "enwan0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:owner": "external",
        "goodkind-mwan-steering:link": {
          "match": { "hardware-address": "` + testenv.RuntimeWANMAC + `" }
        }`,
	)
	if !bytes.Contains(fixture, legacy) {
		t.Fatal("network fixture has no external WAN entry")
	}
	fixture = bytes.Replace(fixture, legacy, typed, 1)
	if err := os.WriteFile(filepath.Join(networkDir, "network.json"), fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	networkdDir := filepath.Join(root, "networkd")
	if err := os.MkdirAll(networkdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	configPath := filepath.Join(root, "config.toml")
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[daemon.modules.addresses]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = false\n",
		filepath.Join(root, "addresses.json"),
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"mgmt-host",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	downstream := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29"},
		[]string{"192.0.2.2/29"},
		"",
	)
	defer downstream.Namespace.Close()
	provider := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwan0",
		"wan-host",
		[]string{"198.51.100.1/24", "2001:db8:2::1/64"},
		[]string{"198.51.100.2/24", "2001:db8:2::2/64"},
		testenv.RuntimeWANMAC,
	)
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	services := testenv.StartProtocolServices(t, root)
	defer testenv.StopProtocolServices(t, services)
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.AddRuntimeDefault(t, "enwan0", "198.51.100.2")
	testenv.AddRuntimeDefault(t, "enwan0", "2001:db8:2::2")
	testenv.AddRuntimeRoute(t, gateway, downstream.Namespace, "198.51.100.0/24", "192.0.2.1")
	testenv.AddRuntimeRoute(t, gateway, provider.Namespace, "192.0.2.0/29", "198.51.100.1")
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(protocolRunnerBinaryEnv),
		configPath,
		root,
		"daemon",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_steer", 10*time.Second)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.AssertProtocolServicesRunning(t, services)
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.WaitRuntimeTCP(
		t,
		daemon,
		gateway,
		provider.Namespace,
		downstream.Namespace,
		"tcp4",
		"198.51.100.2:30522",
		"192.0.2.2:0",
		time.Now().Add(15*time.Second),
	)
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.AssertRuntimeDaemonRunning(t, daemon)
}

func TestCrashProtocolService(t *testing.T) {
	// A replacement DHCP server needs the old listener to close even if graceful cleanup stalls.
	const childEnv = "MWAN_CRASH_PROTOCOL_SERVICE_TEST_CHILD"
	const readyByte = 1
	if os.Getenv(childEnv) == "1" {
		signal.Ignore(syscall.SIGTERM)
		if _, err := os.Stdout.Write([]byte{readyByte}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}

	ready, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	defer writer.Close()
	if err := ready.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	command.Env = append(os.Environ(), childEnv+"=1")
	command.Stdout, command.Stderr = writer, os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	service := testenv.ProtocolService{Name: "DHCP outage fixture", Command: command}
	var marker [1]byte
	if _, err := io.ReadFull(ready, marker[:]); err != nil || marker[0] != readyByte {
		input.Close()
		testenv.StopProtocolService(t, service)
		t.Fatalf("wait for SIGTERM ignoring child: marker=%v err=%v", marker, err)
	}

	testenv.CrashProtocolService(t, service)

	if command.ProcessState == nil {
		t.Fatal("crash returned before the child exited")
	}
	status, ok := command.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || status.Signal() != syscall.SIGKILL {
		t.Fatalf("child did not exit from SIGKILL: %v", command.ProcessState)
	}
}
