//go:build linux

package nftables

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/firewall"
)

func TestCompileRuleHandlesAllCompiledExpressions(t *testing.T) {
	t.Parallel()

	cfg := firewall.Config{
		Enabled:              true,
		InternalInterfaces:   []string{"lan0", "lan1"},
		InternalNetworksIPv4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		ManagementInterface:  "mgmt0",
		ManagementServices: []firewall.Service{
			{Protocol: "tcp", Port: 22},
			{
				Protocol: "udp",
				Port:     51820,
				Sources:  []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			},
		},
		KnownInterfaces: []string{"lan0", "lan1", "mgmt0", "wan0", "wan1"},
		LocalPermits: []firewall.TransportPermit{
			{
				InputInterface:  "wan0",
				Family:          firewall.IPv4,
				Protocol:        "udp",
				SourcePort:      67,
				DestinationPort: 68,
			},
			{
				InputInterface: "wan0",
				Family:         firewall.IPv4,
				Protocol:       firewall.ProtocolIPv6InIPv4,
			},
			{
				InputInterface: "wan0",
				Family:         firewall.IPv6,
				Protocol:       "icmpv6",
			},
		},
		Paths: []firewall.ForwardingPath{
			{InternalInterface: "lan0", ExternalInterface: "wan0", IPv4: true, IPv6: true},
			{InternalInterface: "lan1", ExternalInterface: "wan1", IPv4: true, IPv6: true},
		},
		Providers: []firewall.Provider{
			{
				Interface:      "wan0",
				Mark:           100,
				ForcedDSCP:     46,
				MasqueradeIPv4: true,
				ReducedMTU:     true,
				StaticMappings: []firewall.Mapping{
					{
						External: netip.MustParseAddr("203.0.113.10"),
						Internal: netip.MustParseAddr("192.0.2.10"),
					},
				},
			},
			{
				Interface: "wan1",
				Mark:      200,
			},
		},
		Policies: []firewall.Policy{
			{
				Name:              "pin_video",
				ConnectionID:      "wan0",
				ProviderInterface: "wan0",
				Protocol:          "udp",
				SourceAddresses: []netip.Addr{
					netip.MustParseAddr("192.0.2.5"),
					netip.MustParseAddr("192.0.2.6"),
				},
				SourcePort:      12345,
				DestinationPort: 28417,
				DestinationPrefixes: []netip.Prefix{
					netip.MustParsePrefix("198.51.100.0/24"),
					netip.MustParsePrefix("198.51.101.0/24"),
				},
			},
		},
	}

	ruleset, err := firewall.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	for _, chain := range ruleset.Chains {
		for _, rule := range chain.Rules {
			compiled, err := compileRule(rule.Expression)
			if err != nil {
				t.Fatalf(
					"compileRule(%s %s %q): %v",
					chain.Table.Name,
					chain.Name,
					rule.Expression,
					err,
				)
			}

			if len(compiled.exprs) == 0 {
				t.Fatalf("compileRule(%q) produced zero expressions", rule.Expression)
			}
		}
	}
}

func TestIntervalElementsMergesAdjacentAndOverlappingPrefixes(t *testing.T) {
	t.Parallel()

	elements, err := intervalElements(
		[]netip.Prefix{
			netip.MustParsePrefix("198.51.101.0/24"),
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("198.51.100.128/25"),
		},
		false,
	)
	if err != nil {
		t.Fatalf("intervalElements: %v", err)
	}

	if len(elements) != 2 {
		t.Fatalf("got %d elements, want 2 merged interval bounds: %+v", len(elements), elements)
	}

	wantStart := netip.MustParseAddr("198.51.100.0").AsSlice()
	wantEnd := netip.MustParseAddr("198.51.102.0").AsSlice()
	if !bytes.Equal(elements[0].Key, wantStart) || elements[0].IntervalEnd {
		t.Fatalf("start element = %+v, want %v (IntervalEnd=false)", elements[0], wantStart)
	}

	if !bytes.Equal(elements[1].Key, wantEnd) || !elements[1].IntervalEnd {
		t.Fatalf("end element = %+v, want %v (IntervalEnd=true)", elements[1], wantEnd)
	}
}

func TestCtMarkSetComparison(t *testing.T) {
	t.Parallel()

	expected := &expr.Ct{Key: expr.CtKeyMARK, SourceRegister: true, Register: 1}
	same := &expr.Ct{Key: expr.CtKeyMARK, SourceRegister: true, Register: 1}
	wrongSource := &expr.Ct{Key: expr.CtKeyMARK, SourceRegister: false, Register: 1}
	wrongRegister := &expr.Ct{Key: expr.CtKeyMARK, SourceRegister: true, Register: 2}
	wrongKey := &expr.Ct{Key: expr.CtKeySTATE, SourceRegister: true, Register: 1}

	if matched, handled := matchExprEqual(same, expected); !handled || !matched {
		t.Fatalf("expected matching ct mark write, got matched=%v handled=%v", matched, handled)
	}

	if matched, handled := matchExprEqual(wrongSource, expected); !handled || matched {
		t.Fatalf(
			"expected SourceRegister mismatch to fail, got matched=%v handled=%v",
			matched,
			handled,
		)
	}

	if matched, handled := matchExprEqual(wrongRegister, expected); !handled || matched {
		t.Fatalf("expected Register mismatch to fail, got matched=%v handled=%v", matched, handled)
	}

	if matched, handled := matchExprEqual(wrongKey, expected); !handled || matched {
		t.Fatalf("expected Key mismatch to fail, got matched=%v handled=%v", matched, handled)
	}
}

func TestSingleAddressNATComparison(t *testing.T) {
	t.Parallel()

	expected := &expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1}
	sameZero := &expr.NAT{
		Type:       expr.NATTypeDestNAT,
		Family:     unix.NFPROTO_IPV4,
		RegAddrMin: 1,
		RegAddrMax: 0,
	}
	echoedMax := &expr.NAT{
		Type:       expr.NATTypeDestNAT,
		Family:     unix.NFPROTO_IPV4,
		RegAddrMin: 1,
		RegAddrMax: 1,
	}
	wrongMax := &expr.NAT{
		Type:       expr.NATTypeDestNAT,
		Family:     unix.NFPROTO_IPV4,
		RegAddrMin: 1,
		RegAddrMax: 2,
	}
	wrongMin := &expr.NAT{
		Type:       expr.NATTypeDestNAT,
		Family:     unix.NFPROTO_IPV4,
		RegAddrMin: 2,
		RegAddrMax: 2,
	}

	if !actionExprEqual(sameZero, expected, nil, nil) {
		t.Fatal("expected single-address NAT to accept RegAddrMax=0")
	}

	if !actionExprEqual(echoedMax, expected, nil, nil) {
		t.Fatal("expected single-address NAT to accept RegAddrMax==RegAddrMin")
	}

	if actionExprEqual(wrongMax, expected, nil, nil) {
		t.Fatal("expected single-address NAT to reject RegAddrMax!=RegAddrMin")
	}

	if actionExprEqual(wrongMin, expected, nil, nil) {
		t.Fatal("expected single-address NAT to reject wrong RegAddrMin")
	}
}
