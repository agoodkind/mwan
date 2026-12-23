package tests_test

import (
	"bytes"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/cli"
	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/loadgen"
	"goodkind.io/mwan/fieldtest/tests"
)

func TestCleanRestartRegisteredInListAndDescribe(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := cli.RunProcess([]string{"mwan-fieldtest", "list"}, &stdout, &stderr, tests.All(), nil)
	if code != 0 {
		t.Fatalf("list exited %d: stderr=%s", code, stderr.String())
	}

	if !strings.Contains(stdout.String(), "clean-restart") {
		t.Fatalf("list stdout missing clean-restart: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = cli.RunProcess(
		[]string{"mwan-fieldtest", "describe", "changes", "clean-restart"},
		&stdout,
		&stderr,
		tests.All(),
		nil,
	)
	if code != 0 {
		t.Fatalf("describe exited %d: stderr=%s", code, stderr.String())
	}

	out := stdout.String()

	for _, want := range []string{
		"changes clean-restart",
		"openflow-dataplane",
		"1500,1600",
		"drop-packets-5",
		"remove-route",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("describe output missing %q:\n%s", want, out)
		}
	}
}

func TestCleanRestartSingleISPStreamsMatchRFC(t *testing.T) {
	cfg := lab.Config{
		Gateway: lab.GatewayConfig{
			GRPCAddress:            "192.0.2.10:50051",
			ManagementInterface:    "ens1f1",
			NetworkConfigSHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			ExpectedTranslatedIPv4: "203.0.113.10",
			Capabilities:           []lab.Capability{lab.OpenFlowDataplane},
		},
		LoadHost: lab.LoadHostConfig{
			Probe: lab.NamespacePort{
				Namespace:      "probe",
				Interface:      "nic0",
				SpeedMbps:      25000,
				IPv4:           "10.0.0.2",
				IPv6:           "fd00:10::2",
				TranslatedIPv6: "2001:db8:10:e9fe::2",
			},
			ISP: lab.NamespacePort{
				Namespace: "isp",
				Interface: "nic1",
				SpeedMbps: 25000,
				IPv4:      "198.51.100.2",
				IPv6:      "2001:db8:20::2",
			},
			TestRoute: lab.RouteSpec{
				Namespace: "probe",
				Prefix:    "198.51.100.128/32",
				Gateway:   "10.0.0.1",
				Interface: "nic0",
			},
		},
	}

	streams, err := harness.BuildSingleISPStreams(
		cfg,
		loadgen.BothFamilies,
		loadgen.BothDirections,
		1000,
		0,
	)
	if err != nil {
		t.Fatalf("BuildSingleISPStreams: %v", err)
	}

	if len(streams) != 4 {
		t.Fatalf("got %d streams, want 4", len(streams))
	}

	// ipv4-out: probe -> isp, NAPT rewrites source IP and source port, TTL 64 -> 63.
	v4Out := streams[0]
	if v4Out.Name != "ipv4-out" ||
		v4Out.SendNS != "probe" ||
		v4Out.RecvNS != "isp" ||
		v4Out.Packet.SrcAddr.String() != "10.0.0.2" ||
		v4Out.Packet.DstAddr.String() != "198.51.100.2" ||
		v4Out.Packet.TTL != 64 ||
		v4Out.Expected.SrcAddr.String() != "203.0.113.10" ||
		v4Out.Expected.SrcPort != 0 ||
		v4Out.Expected.DstAddr.String() != "198.51.100.2" ||
		v4Out.Expected.DstPort != v4Out.Packet.DstPort ||
		v4Out.Expected.TTL != 63 {
		t.Fatalf("ipv4-out mismatch: %+v", v4Out)
	}

	// ipv4-reply: isp -> probe using ReplyTo ipv4-out, same UDP sockets, TTL 64 -> 63.
	v4Reply := streams[1]
	if v4Reply.Name != "ipv4-reply" ||
		v4Reply.ReplyTo != "ipv4-out" ||
		v4Reply.SendNS != "isp" ||
		v4Reply.RecvNS != "probe" ||
		v4Reply.Packet.SrcAddr.String() != "198.51.100.2" ||
		v4Reply.Packet.SrcPort != v4Out.Packet.DstPort ||
		v4Reply.Packet.TTL != 64 ||
		v4Reply.Expected.SrcAddr.String() != "198.51.100.2" ||
		v4Reply.Expected.SrcPort != v4Out.Packet.DstPort ||
		v4Reply.Expected.DstAddr.String() != "10.0.0.2" ||
		v4Reply.Expected.DstPort != v4Out.Packet.SrcPort ||
		v4Reply.Expected.TTL != 63 {
		t.Fatalf("ipv4-reply mismatch: %+v", v4Reply)
	}

	// ipv6-out: probe -> isp, stateless NPTv6 translates source IP, ports unchanged, Hop Limit 64 -> 63.
	v6Out := streams[2]
	if v6Out.Name != "ipv6-out" ||
		v6Out.SendNS != "probe" ||
		v6Out.RecvNS != "isp" ||
		v6Out.Packet.SrcAddr.String() != "fd00:10::2" ||
		v6Out.Packet.DstAddr.String() != "2001:db8:20::2" ||
		v6Out.Packet.TTL != 64 ||
		v6Out.Expected.SrcAddr.String() != "2001:db8:10:e9fe::2" ||
		v6Out.Expected.SrcPort != v6Out.Packet.SrcPort ||
		v6Out.Expected.DstAddr.String() != "2001:db8:20::2" ||
		v6Out.Expected.DstPort != v6Out.Packet.DstPort ||
		v6Out.Expected.TTL != 63 {
		t.Fatalf("ipv6-out mismatch: %+v", v6Out)
	}

	// ipv6-in: isp -> probe unsolicited inbound to TranslatedIPv6, ports unchanged, Hop Limit 64 -> 63.
	v6In := streams[3]
	if v6In.Name != "ipv6-in" ||
		v6In.SendNS != "isp" ||
		v6In.RecvNS != "probe" ||
		v6In.Packet.SrcAddr.String() != "2001:db8:20::2" ||
		v6In.Packet.DstAddr.String() != "2001:db8:10:e9fe::2" ||
		v6In.Packet.TTL != 64 ||
		v6In.Expected.SrcAddr.String() != "2001:db8:20::2" ||
		v6In.Expected.SrcPort != v6In.Packet.SrcPort ||
		v6In.Expected.DstAddr.String() != "fd00:10::2" ||
		v6In.Expected.DstPort != v6In.Packet.DstPort ||
		v6In.Expected.TTL != 63 {
		t.Fatalf("ipv6-in mismatch: %+v", v6In)
	}
}
