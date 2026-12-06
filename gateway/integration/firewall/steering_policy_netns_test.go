//go:build linux && netns

package firewall_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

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
				reloadMappingPacketNetwork(t, daemon)
				testenv.WaitMappedRuntimeRule(t, daemon, "inet", "mangle", pinned, 10*time.Second)
				assertMappingDaemonPID(t, daemon, pid)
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
