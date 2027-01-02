//go:build netns

package steering

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/controller"
	kernelnpt "goodkind.io/mwan/core/kernel/npt"
	kernelsteering "goodkind.io/mwan/core/kernel/steering"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/nptv6"
	"goodkind.io/mwan/core/wanstate"
	ebpfbackend "goodkind.io/mwan/daemon/internal/backends/ebpf"
	nftbackend "goodkind.io/mwan/daemon/internal/backends/nftables"
)

const (
	steerChainPriority nftables.ChainPriority = -99
	// Linux uses net.core.rmem_default for sockets without an explicit buffer size.
	// The testbed gateway used this 212992-byte default when the overflow occurred.
	defaultReceiveBufferBytes = 212992
	defaultReceiveBufferPath  = "/proc/sys/net/core/rmem_default"
	// A standalone reproduction overflowed a 212992-byte buffer on every run with
	// at least 60 map rules. The test rejects smaller buildRules results before
	// Apply to require a batch that consistently reproduced the overflow.
	minimumMapRules  = 60
	batchMemberCount = 40
)

func TestApplyCommitsBatchLargerThanDefaultReceiveBuffer(t *testing.T) {
	useDefaultReceiveBuffer(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	namespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer namespace.Close()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Error(err)
		}
	}()

	members := make([]kernelsteering.Member, 0, batchMemberCount)
	routing := make(map[string]wanstate.MemberRouting, batchMemberCount)
	translation := make(map[string]wanstate.MemberTranslation, batchMemberCount)
	health := make(map[string]wanstate.MemberHealth, batchMemberCount)
	for index := range batchMemberCount {
		name := fmt.Sprintf("wan%d", index)
		members = append(
			members,
			kernelsteering.Member{
				WANRef: controller.WANRef{Name: name, Iface: name},
				Mark:   uint32(index + 1),
				Weight: 1,
			},
		)
		carrying := index < 2
		routing[name] = wanstate.MemberRouting{
			Carrying:         carrying,
			SelectionEnabled: carrying,
			V4Ready:          carrying,
			V6Ready:          carrying,
		}
		translation[name] = wanstate.MemberTranslation{
			V4: wanstate.FamilyTranslation{Mode: "native", Ready: carrying},
			V6: wanstate.FamilyTranslation{Mode: "native", Ready: carrying},
		}
		if carrying {
			health[name] = wanstate.MemberHealth{Verdict: wanstate.HealthHealthy}
		}
	}
	store := wanstate.New()
	store.SetRouting(0, routing)
	store.SetTranslation(translation)
	store.SetHealth(health)
	var rules []kernelsteering.Rule
	backend := testSteeringBackend{
		nft: nftbackend.NewSteeringApplier(),
		routesV6: map[netip.Prefix]netstate.CurrentRoute{
			netip.MustParsePrefix("fd00::/64"): {Dev: "lan"},
		},
		onApply: func(applied []kernelsteering.Rule) {
			rules = applied
		},
	}
	mod, err := kernelsteering.New(kernelsteering.Config{
		InternalInterfaces: []string{"lan"},
		InternalNetworksV4: []string{"10.0.0.0/24"},
		HashMode:           string(kernelsteering.HashModeRandom),
		Members:            members,
	}, backend)
	if err != nil {
		t.Fatal(err)
	}
	monitorCtx, stop := context.WithCancel(context.Background())
	err = mod.Init(monitorCtx, &controller.Env{Log: slog.Default(), LiveState: store})
	stop()
	if err != nil {
		t.Fatal(err)
	}
	if err := mod.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatalf("apply batch rules: %v", err)
	}
	mapRules := 0
	for _, rule := range rules {
		if len(rule.Assign.Slots) > 0 {
			mapRules++
		}
	}
	if mapRules < minimumMapRules {
		t.Fatalf("map rules = %d, want at least %d", mapRules, minimumMapRules)
	}
	if listed := listedSteeringRules(t); listed != len(rules) {
		t.Fatalf(
			"nft lists %d rules in table inet %s, want %d",
			listed,
			kernelsteering.TableName,
			len(rules),
		)
	}
}

// A larger receive buffer could let the test pass without the production fix.
// Linux 7.0 rejects writes to net.core.rmem_default in a new network namespace.
// This helper sets the default in the namespace where the test starts.
func useDefaultReceiveBuffer(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(defaultReceiveBufferPath)
	if err != nil {
		t.Fatal(err)
	}
	original := strings.TrimSpace(string(raw))
	want := strconv.Itoa(defaultReceiveBufferBytes)
	if original == want {
		return
	}
	if err := os.WriteFile(defaultReceiveBufferPath, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(defaultReceiveBufferPath, []byte(original), 0o600); err != nil {
			t.Errorf("restore net.core.rmem_default to %s: %v", original, err)
		}
	})
}

// nft -j list table inet mwan_steer reads the kernel ruleset independently of
// google/nftables. Count its JSON rule objects to verify the committed rules.
func listedSteeringRules(t *testing.T) int {
	t.Helper()
	output, err := exec.Command(
		"nft",
		"-j",
		"list",
		"table",
		"inet",
		kernelsteering.TableName,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table inet %s: %v\n%s", kernelsteering.TableName, err, output)
	}
	var listing struct {
		Nftables []struct {
			Rule *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(output, &listing); err != nil {
		t.Fatalf("decode nft listing: %v\n%s", err, output)
	}
	count := 0
	for _, object := range listing.Nftables {
		if object.Rule != nil && object.Rule.Family == "inet" &&
			object.Rule.Table == kernelsteering.TableName {
			count++
		}
	}
	return count
}

func TestPinnedFlowRespectsFamilyEligibility(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	namespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer namespace.Close()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Error(err)
		}
	}()
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	lan, client := hairpinVeth(t, "lan", "client")
	badWAN, badPeer := hairpinVeth(t, "badwan", "badpeer")
	goodWAN, goodPeer := hairpinVeth(t, "goodwan", "goodpeer")
	if err := netlink.AddrAdd(
		lan,
		&netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 0, 0, 1), Mask: net.CIDRMask(24, 32)}},
	); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		link  netlink.Link
		table int
	}{
		{badWAN, unix.RT_TABLE_MAIN},
		{badWAN, 100},
		{goodWAN, 200},
	} {
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: item.link.Attrs().Index,
			Table:     item.table,
			Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		}); err != nil {
			t.Fatal(err)
		}
		if err := netlink.NeighSet(&netlink.Neigh{
			LinkIndex:    item.link.Attrs().Index,
			IP:           net.IPv4(198, 51, 100, 8),
			HardwareAddr: peerFor(item.link, badWAN, badPeer, goodPeer).Attrs().HardwareAddr,
			State:        netlink.NUD_PERMANENT,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    lan.Attrs().Index,
		IP:           net.IPv4(10, 0, 0, 3),
		HardwareAddr: client.Attrs().HardwareAddr,
		State:        netlink.NUD_PERMANENT,
	}); err != nil {
		t.Fatal(err)
	}
	routeRule := netlink.NewRule()
	routeRule.Family, routeRule.Priority, routeRule.Mark, routeRule.Table = unix.AF_INET, 100, 2, 200
	if err := netlink.RuleAdd(routeRule); err != nil {
		t.Fatal(err)
	}
	firstProviderRule := netlink.NewRule()
	firstProviderRule.Family, firstProviderRule.Priority, firstProviderRule.Mark, firstProviderRule.Table = unix.AF_INET, 101, 1, 100
	if err := netlink.RuleAdd(firstProviderRule); err != nil {
		t.Fatal(err)
	}
	installLatePin(t, "lan", 1)
	installLegacySteeringChain(t)
	store := wanstate.New()
	setEligibility := func(badEligible, goodEligible bool) {
		store.SetRouting(0, map[string]wanstate.MemberRouting{
			"bad": {
				Carrying:         false,
				SelectionEnabled: false,
				V4Ready:          badEligible,
			},
			"good": {
				Carrying:         goodEligible,
				SelectionEnabled: goodEligible,
				V4Ready:          goodEligible,
			},
		})
		store.SetTranslation(map[string]wanstate.MemberTranslation{
			"bad":  {V4: wanstate.FamilyTranslation{Mode: "native", Ready: badEligible}},
			"good": {V4: wanstate.FamilyTranslation{Mode: "native", Ready: goodEligible}},
		})
		health := map[string]wanstate.MemberHealth{}
		if badEligible {
			health["bad"] = wanstate.MemberHealth{Verdict: wanstate.HealthHealthy}
		}
		if goodEligible {
			health["good"] = wanstate.MemberHealth{Verdict: wanstate.HealthHealthy}
		}
		store.SetHealth(health)
	}
	setEligibility(false, true)
	backend := testSteeringBackend{
		nft: nftbackend.NewSteeringApplier(),
		routesV6: map[netip.Prefix]netstate.CurrentRoute{
			netip.MustParsePrefix("fd00::/64"): {Dev: "lan"},
		},
	}
	mod, err := kernelsteering.New(kernelsteering.Config{
		InternalInterfaces: []string{"lan"},
		InternalNetworksV4: []string{"10.0.0.0/24"},
		HashMode:           string(kernelsteering.HashModeRandom),
		Members: []kernelsteering.Member{
			{WANRef: controller.WANRef{Name: "bad", Iface: "badwan"}, Mark: 1, Tier: 2, Weight: 1},
			{WANRef: controller.WANRef{Name: "good", Iface: "goodwan"}, Mark: 2, Tier: 1, Weight: 1},
		},
	}, backend)
	if err != nil {
		t.Fatal(err)
	}
	monitorCtx, stop := context.WithCancel(context.Background())
	err = mod.Init(monitorCtx, &controller.Env{Log: slog.Default(), LiveState: store})
	stop()
	if err != nil {
		t.Fatal(err)
	}
	if err := mod.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatal(err)
	}
	assertSteeringPriority(t, steerChainPriority)
	goodSocket := packetSocket(t, goodPeer.Attrs().Index)
	sendIPv4Packet(t, lan, client, net.IPv4(198, 51, 100, 8), 30001)
	if !receiveIPv4Packet(goodSocket, net.IPv4(198, 51, 100, 8), 30001) {
		t.Fatal("pinned packet did not exit through the eligible provider")
	}
	setEligibility(true, true)
	if err := mod.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatal(err)
	}
	fallbackRule := netlink.NewRule()
	fallbackRule.Family, fallbackRule.Priority, fallbackRule.IifName, fallbackRule.Table = unix.AF_INET, 50, "lan", 200
	if err := netlink.RuleAdd(fallbackRule); err != nil {
		t.Fatal(err)
	}
	sendIPv4Packet(t, lan, client, net.IPv4(198, 51, 100, 8), 30004)
	if !receiveIPv4Packet(goodSocket, net.IPv4(198, 51, 100, 8), 30004) {
		t.Fatal("priority-50 fallback rejected a mark for another eligible provider")
	}
	if err := netlink.RuleDel(fallbackRule); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RuleDel(firstProviderRule); err != nil {
		t.Fatal(err)
	}
	setEligibility(false, false)
	if err := mod.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatal(err)
	}
	badSocket := packetSocket(t, badPeer.Attrs().Index)
	sendIPv4Packet(t, lan, client, net.IPv4(198, 51, 100, 8), 30002)
	if receiveIPv4Packet(badSocket, net.IPv4(198, 51, 100, 8), 30002) {
		t.Fatal("packet exited through the ineligible main-table provider")
	}
	if receiveIPv4Packet(goodSocket, net.IPv4(198, 51, 100, 8), 30002) {
		t.Fatal("packet exited through a provider when neither was eligible")
	}
	clientSocket := packetSocket(t, client.Attrs().Index)
	sendIPv4Packet(t, lan, client, net.IPv4(10, 0, 0, 3), 30003)
	if !receiveIPv4Packet(clientSocket, net.IPv4(10, 0, 0, 3), 30003) {
		t.Fatal("internal delivery failed with no eligible provider")
	}
}

func peerFor(link, badWAN, badPeer, goodPeer netlink.Link) netlink.Link {
	if link.Attrs().Index == badWAN.Attrs().Index {
		return badPeer
	}
	return goodPeer
}

func installLegacySteeringChain(t *testing.T) {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := conn.AddTable(&nftables.Table{
		Name:   kernelsteering.TableName,
		Family: nftables.TableFamilyINet,
	})
	priority, policy := nftables.ChainPriority(-149), nftables.ChainPolicyAccept
	conn.AddChain(&nftables.Chain{
		Name:     kernelsteering.ChainName,
		Table:    table,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: &priority,
		Type:     nftables.ChainTypeFilter,
		Policy:   &policy,
	})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	assertSteeringPriority(t, priority)
}

func assertSteeringPriority(t *testing.T, want nftables.ChainPriority) {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := conn.ListChain(
		&nftables.Table{Name: kernelsteering.TableName, Family: nftables.TableFamilyINet},
		kernelsteering.ChainName,
	)
	if err != nil {
		t.Fatal(err)
	}
	if chain.Priority == nil || *chain.Priority != want {
		t.Fatalf("steering priority = %v, want %d", chain.Priority, want)
	}
}

func installLatePin(t *testing.T, internal string, mark uint32) {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := conn.AddTable(&nftables.Table{
		Name:   "test_pin",
		Family: nftables.TableFamilyINet,
	})
	priority, policy := nftables.ChainPriority(-100), nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    table,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: &priority,
		Type:     nftables.ChainTypeFilter,
		Policy:   &policy,
	})
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte(internal), 0)},
			&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
			&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
		},
	})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
}

func packetSocket(t *testing.T, index int) int {
	t.Helper()
	socket, err := unix.Socket(
		unix.AF_PACKET,
		unix.SOCK_RAW,
		int(hairpinNetworkShort(unix.ETH_P_IP)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(socket) })
	if err := unix.Bind(
		socket,
		&unix.SockaddrLinklayer{
			Ifindex:  index,
			Protocol: hairpinNetworkShort(unix.ETH_P_IP),
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(
		socket,
		unix.SOL_SOCKET,
		unix.SO_RCVTIMEO,
		&unix.Timeval{Sec: 1},
	); err != nil {
		t.Fatal(err)
	}
	return socket
}

func sendIPv4Packet(t *testing.T, lan, client netlink.Link, destination net.IP, sourcePort uint16) {
	t.Helper()
	socket := packetSocket(t, client.Attrs().Index)
	frame := make([]byte, 14+20+8)
	copy(frame[:6], lan.Attrs().HardwareAddr)
	copy(frame[6:12], client.Attrs().HardwareAddr)
	binary.BigEndian.PutUint16(frame[12:14], unix.ETH_P_IP)
	frame[14], frame[15], frame[22], frame[23] = 0x45, 0, 64, 17
	binary.BigEndian.PutUint16(frame[16:18], 28)
	copy(frame[26:30], net.IPv4(10, 0, 0, 2).To4())
	copy(frame[30:34], destination.To4())
	binary.BigEndian.PutUint16(frame[34:36], sourcePort)
	binary.BigEndian.PutUint16(frame[36:38], 443)
	binary.BigEndian.PutUint16(frame[38:40], 8)
	binary.BigEndian.PutUint16(frame[24:26], ipv4Checksum(frame[14:34]))
	if err := unix.Sendto(
		socket,
		frame,
		0,
		&unix.SockaddrLinklayer{
			Ifindex:  client.Attrs().Index,
			Protocol: hairpinNetworkShort(unix.ETH_P_IP),
		},
	); err != nil {
		t.Fatal(err)
	}
}

func receiveIPv4Packet(socket int, destination net.IP, sourcePort uint16) bool {
	frame := make([]byte, 2048)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		count, from, err := unix.Recvfrom(socket, frame, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false
		}
		if link, ok := from.(*unix.SockaddrLinklayer); ok && link.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if count >= 42 && frame[22] == 63 && net.IP(frame[30:34]).Equal(destination) &&
			binary.BigEndian.Uint16(frame[34:36]) == sourcePort {
			return true
		}
	}
	return false
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func TestHairpinPacketKeepsInternalRoute(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	namespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer namespace.Close()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Error(err)
		}
	}()
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	lan, client := hairpinVeth(t, "lan", "client")
	wan, _ := hairpinVeth(t, "wan", "internet")
	internal := netip.MustParseAddr("fd01:203:405:1::1234")
	secondInternal := netip.MustParseAddr("fd01:203:405:2::5678")
	secondExternal := netip.MustParseAddr("2001:db8:1:d551::5678")
	pair := nptv6.PrefixPair{
		ID:       7,
		Internal: netip.MustParsePrefix("fd01:203:405::/48"),
		External: netip.MustParsePrefix("2001:db8:1::/48"),
	}
	_, internalNetwork, err := net.ParseCIDR(pair.Internal.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: lan.Attrs().Index,
		Dst:       internalNetwork,
	}); err != nil {
		t.Fatalf("internal route: %v", err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    lan.Attrs().Index,
		IP:           net.IP(secondInternal.AsSlice()),
		HardwareAddr: client.Attrs().HardwareAddr,
		State:        netlink.NUD_PERMANENT,
	}); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: wan.Attrs().Index,
		Table:     200,
		Dst:       &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}); err != nil {
		t.Fatalf("provider route: %v", err)
	}
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET6
	rule.Priority = 100
	rule.Mark = 2
	rule.Table = 200
	if err := netlink.RuleAdd(rule); err != nil {
		t.Fatalf("provider rule: %v", err)
	}
	translator, err := ebpfbackend.New()
	if err != nil {
		t.Fatal(err)
	}
	defer translator.Close()
	states, err := translator.Reconcile([]kernelnpt.InterfacePolicy{
		{
			IfIndex:  lan.Attrs().Index,
			Internal: true,
			Pairs:    []nptv6.PrefixPair{pair},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range states {
		if !state.Ready {
			t.Fatalf("NPT attachment is not ready: %+v", state)
		}
	}
	store := wanstate.New()
	store.SetRouting(0, map[string]wanstate.MemberRouting{
		"wan": {Carrying: true, SelectionEnabled: true, V6Ready: true},
	})
	store.SetTranslation(map[string]wanstate.MemberTranslation{
		"wan": {V6: wanstate.FamilyTranslation{Mode: "native", Ready: true}},
	})
	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan": {Verdict: wanstate.HealthHealthy},
	})
	mod, err := kernelsteering.New(kernelsteering.Config{
		InternalInterfaces: []string{"lan"},
		InternalNetworksV4: []string{"10.250.250.0/29"},
		HashMode:           string(kernelsteering.HashModeRandom),
		Members: []kernelsteering.Member{
			{WANRef: controller.WANRef{Name: "wan", Iface: "wan"}, Mark: 2, Weight: 1},
		},
	}, testSteeringBackend{
		nft: nftbackend.NewSteeringApplier(),
		routesV6: map[netip.Prefix]netstate.CurrentRoute{
			pair.Internal: {Dev: lan.Attrs().Name},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	monitorCtx, stop := context.WithCancel(context.Background())
	err = mod.Init(monitorCtx, &controller.Env{Log: slog.Default(), LiveState: store})
	stop()
	if err != nil {
		t.Fatal(err)
	}
	if err := mod.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatal(err)
	}
	socket, err := unix.Socket(
		unix.AF_PACKET,
		unix.SOCK_RAW,
		int(hairpinNetworkShort(unix.ETH_P_IPV6)),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(socket)
	if err := unix.Bind(
		socket,
		&unix.SockaddrLinklayer{
			Ifindex:  client.Attrs().Index,
			Protocol: hairpinNetworkShort(unix.ETH_P_IPV6),
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(
		socket,
		unix.SOL_SOCKET,
		unix.SO_RCVTIMEO,
		&unix.Timeval{Sec: 2},
	); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14+40+8+8)
	copy(frame[:6], lan.Attrs().HardwareAddr)
	copy(frame[6:12], client.Attrs().HardwareAddr)
	binary.BigEndian.PutUint16(frame[12:14], unix.ETH_P_IPV6)
	frame[14] = 0x60
	binary.BigEndian.PutUint16(frame[18:20], 16)
	frame[20], frame[21] = 17, 64
	copy(frame[22:38], internal.AsSlice())
	copy(frame[38:54], secondExternal.AsSlice())
	binary.BigEndian.PutUint16(frame[54:56], 12345)
	binary.BigEndian.PutUint16(frame[56:58], 23456)
	binary.BigEndian.PutUint16(frame[58:60], 16)
	copy(frame[62:], []byte("hairpin!"))
	binary.BigEndian.PutUint16(frame[60:62], hairpinChecksum(frame))
	if err := unix.Sendto(
		socket,
		frame,
		0,
		&unix.SockaddrLinklayer{
			Ifindex:  client.Attrs().Index,
			Protocol: hairpinNetworkShort(unix.ETH_P_IPV6),
		},
	); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 2048)
	for {
		count, _, err := unix.Recvfrom(socket, data, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("internal hairpin packet was not forwarded to the client: %v", err)
		}
		if count != len(frame) || data[21] != 63 ||
			!bytes.Equal(data[62:count], []byte("hairpin!")) {
			continue
		}
		destination := netip.AddrFrom16([16]byte(data[38:54]))
		if destination != secondInternal {
			t.Fatalf("hairpin destination = %s, want %s", destination, secondInternal)
		}
		return
	}
}

func hairpinVeth(t *testing.T, name, peerName string) (netlink.Link, netlink.Link) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		PeerName:  peerName,
	}); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []netlink.Link{link, peer} {
		if err := netlink.LinkSetUp(item); err != nil {
			t.Fatal(err)
		}
	}
	return link, peer
}

func hairpinNetworkShort(value uint16) uint16 { return value>>8 | value<<8 }

func hairpinChecksum(frame []byte) uint16 {
	var sum uint32
	for i := 22; i < 54; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(frame[i : i+2]))
	}
	sum += uint32(len(frame)-54) + uint32(frame[20])
	for i := 54; i < len(frame); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(frame[i : i+2]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
