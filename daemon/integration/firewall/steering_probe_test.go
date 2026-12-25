//go:build firewall

package firewall_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/observation"
)

func TestCloudflareObservationExecutorRuntime(t *testing.T) {
	settingsPath := os.Getenv("MWAN_OBSERVATION_RUNTIME_SETTINGS")
	checksPath := os.Getenv("MWAN_OBSERVATION_CLOUDFLARE_CHECKS")
	if settingsPath == "" || checksPath == "" {
		t.Skip("live Cloudflare runtime settings and explicit expected health checks are required")
	}
	var cases []struct {
		Check   observation.CheckSpec `json:"check"`
		Outcome observation.Outcome   `json:"outcome"`
	}
	input, err := os.ReadFile(checksPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(input, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("live Cloudflare acceptance cases are empty")
	}
	settingsJSON, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings observation.RuntimeConfig
	if err := json.Unmarshal(settingsJSON, &settings); err != nil {
		t.Fatal(err)
	}
	machineID := "cloudflare-observation-local"
	settings.MachineIDPath = filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(settings.MachineIDPath, []byte(machineID), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, acceptance := range cases {
		t.Run(
			acceptance.Check.ID,
			func(t *testing.T) {
				spec := acceptance.Check
				spec.Observer = observation.Endpoint{
					Kind:      observation.EndpointLocal,
					MachineID: machineID,
				}
				result := runCloudflareObservation(t, settings, spec)
				if result.Availability != observation.AvailabilityComplete ||
					result.Outcome != acceptance.Outcome ||
					result.CloudflarePool == nil ||
					len(result.CloudflarePool.Regions) == 0 {
					t.Fatalf("actual pool health differs from expected verdict: %+v", result)
				}
				if observation.RequiredPassed(
					spec,
					result,
					time.Now(),
				) != (acceptance.Outcome == observation.OutcomePass) {
					t.Fatalf("actual health acceptance differs from expected verdict: %+v", result)
				}
				spec.CloudflareExpectedOrigins = []string{"nonexistent-observation-origin.invalid"}
				missing := runCloudflareObservation(t, settings, spec)
				if missing.Availability != observation.AvailabilityMissing ||
					missing.Outcome != observation.OutcomeUnknown ||
					observation.RequiredPassed(spec, missing, time.Now()) {
					t.Fatalf(
						"omitted required origin became pool success or target failure: %+v",
						missing,
					)
				}
				absentSettings := settings
				absentSettings.CloudflareTokenFile = filepath.Join(t.TempDir(), "absent-token")
				unavailable := runCloudflareObservation(t, absentSettings, spec)
				if unavailable.Availability != observation.AvailabilityError ||
					unavailable.Outcome != observation.OutcomeUnknown {
					t.Fatalf("unavailable credential became target failure: %+v", unavailable)
				}
				t.Logf(
					"observed %d real Cloudflare regions with %s verdict",
					len(result.CloudflarePool.Regions),
					result.Outcome,
				)
			},
		)
	}
}

func runCloudflareObservation(
	t *testing.T,
	settings observation.RuntimeConfig,
	spec observation.CheckSpec,
) observation.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(
		t.Context(),
		time.Duration(spec.TimeoutSeconds+5)*time.Second,
	)
	defer cancel()
	executor := observation.NewExecutor(settings, nil)
	return executor.Run(ctx, spec)
}

const pathCasesHealthEnabled = `"enabled":true`

func TestPathRoutingFailureDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(
		t,
		func(t *testing.T, run *testenv.BgpRuntimeRun) {
			run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway)
			testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir)
			config, err := os.OpenFile(run.ConfigPath, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(
				config,
				"[daemon.modules.wan.routes]\nhealth_state_file = %q\n",
				t.TempDir(),
			); err != nil {
				t.Fatal(err)
			}
			if err := config.Close(); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			daemon := run.Start(t, "routing-failure")
			testenv.WaitCombinedTransition(
				t,
				daemon,
				run.Read,
				testenv.TunnelRuntimeUnderlay,
				"ipv4",
				started,
				"unavailable with the routing failure",
				func(transition testenv.CombinedTransition) bool {
					return transition.Current == testenv.CombinedUnavailable &&
						transition.Dependency == "routing" &&
						strings.Contains(transition.Reason, "health state")
				},
			)
		},
	)
}

func TestPathHealthDisabledDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(
		t,
		func(t *testing.T, run *testenv.BgpRuntimeRun) {
			run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway)
			network := testenv.BgpRuntimeNetwork()
			if count := strings.Count(network, pathCasesHealthEnabled); count != 1 {
				t.Fatalf("health setting occurs %d times, want 1", count)
			}
			network = strings.Replace(network, pathCasesHealthEnabled, `"enabled":false`, 1)
			if err := os.WriteFile(
				filepath.Join(run.NetworkDir, "network.json"),
				[]byte(network),
				0o600,
			); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			daemon := run.Start(t, "health-disabled")
			testenv.WaitCombinedReady(
				t,
				daemon,
				run.Read,
				testenv.TunnelRuntimeUnderlay,
				"ipv4",
				started,
			)
			requireBGPRuntimeFamilyV4(t, run.Read, testenv.TunnelRuntimeUnderlay)
			testenv.RequireBGPRuntimeIPv4(t, run, daemon)
		},
	)
}

func requireBGPRuntimeFamilyV4(t *testing.T, read func() string, device string) {
	t.Helper()
	entry, found := testenv.ReadTunnelRuntimeInterface(read, device)
	if state := entry.V4.Ownership; !found || state.Routing != "ready" ||
		state.Readiness != "ready" {
		t.Fatalf(
			"%s ipv4 routing=%s readiness=%s, want ready",
			device,
			state.Routing,
			state.Readiness,
		)
	}
}

const policyUDPPort = 28417

func TestSteeringPolicyReloadSelectsProvider(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, func(t *testing.T, run *testenv.BgpRuntimeRun) {
		topology := setupPolicyPacketNetwork(t, run)
		for index, namespace := range topology.providers {
			testenv.SetRuntimeNamespace(t, namespace)
			for _, target := range []string{policyOriginal, policyReplacement} {
				startProviderUDPResponder(t, target, packetISPs[index].name)
			}
		}
		testenv.SetRuntimeNamespace(t, run.Gateway)
		writeDestinationPolicy(t, run, policyOriginal)
		daemon := run.Start(t, "udp-policy")
		pid := daemon.Command.Process.Pid
		for _, isp := range packetISPs {
			testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, isp.name, "ipv4", "ready", "ready", 10*time.Second)
		}
		for _, pinned := range []string{policyOriginal, policyReplacement} {
			ordinary := policyReplacement
			if pinned == policyReplacement {
				ordinary = policyOriginal
				writeDestinationPolicy(t, run, pinned)
				reloadRuntimeNetwork(t, daemon)
				testenv.WaitMappedRuntimeRule(t, daemon, "inet", "mwan_mangle", pinned, 10*time.Second)
				assertRuntimeDaemonPID(t, daemon, pid)
			}
			testenv.SetRuntimeNamespace(t, topology.clients[0])
			seen := make(map[string]bool)
			for range 32 {
				if got := exchangeProviderUDP(t, pinned); got != "isp-b" {
					t.Fatalf("UDP policy for %s selected %s, want isp-b", pinned, got)
				}
				seen[exchangeProviderUDP(t, ordinary)] = true
			}
			testenv.SetRuntimeNamespace(t, run.Gateway)
			if !seen["isp-a"] || !seen["isp-b"] {
				t.Fatalf("ordinary UDP flows to %s used %v, want both providers", ordinary, seen)
			}
		}
	})
}

func writeDestinationPolicy(t *testing.T, run *testenv.BgpRuntimeRun, destination string) {
	t.Helper()
	policy := fmt.Sprintf(`{"name":"udp_service","connection-id":"isp-b","protocol":"udp","source-address":[%q],"destination-port":%d,"destination-prefix":[%q]}`, packetLANs[0].client4, policyUDPPort, destination+"/32")
	writePolicyPacketNetwork(t, run, []string{policy})
}

func startProviderUDPResponder(t *testing.T, address, name string) {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(address), Port: policyUDPPort})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buffer [64]byte
		for {
			n, peer, err := server.ReadFromUDP(buffer[:])
			if err != nil {
				return
			}
			if _, err := server.WriteToUDP(append(buffer[:n], name...), peer); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = server.Close(); <-done })
}

func exchangeProviderUDP(t *testing.T, target string) string {
	t.Helper()
	client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(packetLANs[0].client4)}, &net.UDPAddr{IP: net.ParseIP(target), Port: policyUDPPort})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(mappingPacketDeadline)); err != nil {
		t.Fatal(err)
	}
	const request = "provider:"
	if _, err := client.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	var buffer [64]byte
	n, err := client.Read(buffer[:])
	if err != nil {
		t.Fatalf("UDP reply from %s: %v", target, err)
	}
	for _, isp := range packetISPs {
		if string(buffer[:n]) == request+isp.name {
			return isp.name
		}
	}
	t.Fatalf("unexpected UDP reply from %s: %q", target, buffer[:n])
	return ""
}
