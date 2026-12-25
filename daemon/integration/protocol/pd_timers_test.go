//go:build protocol

package protocol_test

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/mdlayher/ndp"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
)

type dhcpv6TimerMode int

const (
	dhcpv6TimerLateReply dhcpv6TimerMode = iota
	dhcpv6TimerSilentUntilExpiry

	dhcpv6TimerPrefix         = "2001:db8:30::/60"
	dhcpv6TimerAddress        = "2001:db8:30::1/128"
	dhcpv6TimerT1             = time.Second
	dhcpv6TimerT2             = 5 * time.Second
	dhcpv6TimerPreferred      = 6 * time.Second
	dhcpv6TimerValid          = 8 * time.Second
	dhcpv6TimerReplyDelay     = 3 * time.Second
	dhcpv6TimerWANTable       = 100
	dhcpv6TimerSolicitDelay   = time.Second
	dhcpv6TimerSolicitMaxRT   = 1100 * time.Millisecond
	dhcpv6TimerScheduleMargin = 500 * time.Millisecond
)

type dhcpv6TimerObservation struct {
	messageType         dhcpv6.MessageType
	transactionID       dhcpv6.TransactionID
	elapsed             time.Duration
	received            time.Time
	answered            bool
	replyWriteStarted   time.Time
	replyWriteCompleted time.Time
}

type dhcpv6TimerLog struct {
	mu      sync.Mutex
	entries []dhcpv6TimerObservation
	changed chan struct{}
	failed  chan error
}

func (log *dhcpv6TimerLog) add(observation dhcpv6TimerObservation) int {
	log.mu.Lock()
	log.entries = append(log.entries, observation)
	index := len(log.entries) - 1
	log.mu.Unlock()
	log.notify()
	return index
}

func (log *dhcpv6TimerLog) markReplied(index int, started, completed time.Time) {
	log.mu.Lock()
	log.entries[index].replyWriteStarted = started
	log.entries[index].replyWriteCompleted = completed
	log.entries[index].answered = true
	log.mu.Unlock()
	log.notify()
}

func (log *dhcpv6TimerLog) fail(err error) {
	select {
	case log.failed <- err:
	default:
	}
}

func (log *dhcpv6TimerLog) notify() {
	select {
	case log.changed <- struct{}{}:
	default:
	}
}

func (log *dhcpv6TimerLog) snapshot() []dhcpv6TimerObservation {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]dhcpv6TimerObservation(nil), log.entries...)
}

func (log *dhcpv6TimerLog) wait(
	t *testing.T,
	timeout time.Duration,
	match func(dhcpv6TimerObservation) bool,
) dhcpv6TimerObservation {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		for _, observation := range log.snapshot() {
			if match(observation) {
				return observation
			}
		}
		select {
		case <-log.changed:
		case err := <-log.failed:
			t.Fatal(err)
		case <-timer.C:
			t.Fatalf(
				"expected DHCPv6 message did not arrive within %s: messages=%v",
				timeout,
				log.snapshot(),
			)
		}
	}
}

// Answer Solicit and Request immediately. In late reply mode, delay Renew and Rebind. In
// silent mode, ignore both and the first Solicit after expiry.
func startDHCPv6TimerServer(t *testing.T, mode dhcpv6TimerMode) *dhcpv6TimerLog {
	t.Helper()
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{Port: 547})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	enableDHCPv6TimerTimestamps(t, listener)
	link, err := net.InterfaceByName("wan-vlan")
	if err != nil {
		t.Fatal(err)
	}
	if err := ipv6.NewPacketConn(listener).JoinGroup(
		link,
		&net.UDPAddr{IP: net.ParseIP("ff02::1:2")},
	); err != nil {
		t.Fatal(err)
	}
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 2})
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, err := net.ParseCIDR(dhcpv6TimerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	observations := &dhcpv6TimerLog{
		changed: make(chan struct{}, 1),
		failed:  make(chan error, 1),
	}
	go func() {
		var earliestExpiry time.Time
		ignoredAfterExpiry := false
		buffer := make([]byte, 1500)
		control := make([]byte, unix.CmsgSpace(dhcpv6TimerTimespecSize))
		for {
			count, controlCount, flags, peer, err := listener.ReadMsgUDP(buffer, control)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					observations.fail(err)
				}
				return
			}
			received, err := dhcpv6TimerReceiveTimestamp(control[:controlCount], flags)
			if err != nil {
				observations.fail(err)
				return
			}
			request, err := dhcpv6.MessageFromBytes(buffer[:count])
			if err != nil || request.Options.ClientID() == nil || len(request.Options.IAPD()) != 1 {
				continue
			}
			observation := dhcpv6TimerObservation{
				messageType:   request.MessageType,
				transactionID: request.TransactionID,
				elapsed:       dhcpv6TimerElapsed(request),
				received:      received,
			}
			delay := time.Duration(0)
			switch request.MessageType {
			case dhcpv6.MessageTypeSolicit:
				if mode == dhcpv6TimerSilentUntilExpiry && !earliestExpiry.IsZero() &&
					!received.Before(earliestExpiry) &&
					!ignoredAfterExpiry {
					ignoredAfterExpiry = true
					observations.add(observation)
					continue
				}
			case dhcpv6.MessageTypeRequest:
				ignoredAfterExpiry = false
			case dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
				if mode == dhcpv6TimerSilentUntilExpiry {
					observations.add(observation)
					continue
				}
				delay = dhcpv6TimerReplyDelay
			default:
				continue
			}
			response := dhcpv6TimerResponse(request, serverID, prefix)
			index := observations.add(observation)
			bytes := response.ToBytes()
			write := func() time.Time {
				started := time.Now().Round(0)
				_, err := listener.WriteToUDP(bytes, peer)
				completed := time.Now().Round(0)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						observations.fail(err)
					}
					return time.Time{}
				}
				observations.markReplied(index, started, completed)
				return started
			}
			if delay != 0 {
				time.AfterFunc(delay, func() { write() })
				continue
			}
			started := write()
			if request.MessageType == dhcpv6.MessageTypeRequest && !started.IsZero() {
				earliestExpiry = started.Add(dhcpv6TimerValid)
			}
		}
	}()
	return observations
}

func dhcpv6TimerResponse(
	request *dhcpv6.Message,
	serverID dhcpv6.DUID,
	prefix *net.IPNet,
) *dhcpv6.Message {
	response := &dhcpv6.Message{
		MessageType:   dhcpv6.MessageTypeReply,
		TransactionID: request.TransactionID,
	}
	if request.MessageType == dhcpv6.MessageTypeSolicit {
		response.MessageType = dhcpv6.MessageTypeAdvertise
	}
	dhcpv6.WithClientID(request.Options.ClientID())(response)
	dhcpv6.WithServerID(serverID)(response)
	prefixes := dhcpv6.Options{}
	prefixes.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefix,
		PreferredLifetime: dhcpv6TimerPreferred,
		ValidLifetime:     dhcpv6TimerValid,
	})
	response.AddOption(&dhcpv6.OptIAPD{
		IaId:    request.Options.IAPD()[0].IaId,
		T1:      dhcpv6TimerT1,
		T2:      dhcpv6TimerT2,
		Options: dhcpv6.PDOptions{Options: prefixes},
	})
	return response
}

func dhcpv6TimerElapsed(message *dhcpv6.Message) time.Duration {
	option := message.GetOneOption(dhcpv6.OptionElapsedTime)
	if option == nil || len(option.ToBytes()) != 2 {
		return -1
	}
	return time.Duration(binary.BigEndian.Uint16(option.ToBytes())) * 10 * time.Millisecond
}

func TestOwnedDHCPv6PDLateRenewReplyRuntime(t *testing.T) {
	testOwnedDHCPv6PDTimerRuntime(t, dhcpv6TimerLateReply)
}

func TestOwnedDHCPv6PDSolicitAfterExpiryRuntime(t *testing.T) {
	testOwnedDHCPv6PDTimerRuntime(t, dhcpv6TimerSilentUntilExpiry)
}

func testOwnedDHCPv6PDTimerRuntime(t *testing.T, mode dhcpv6TimerMode) {
	if os.Getenv(dhcpv6RuntimeChildEnv) == "1" {
		runOwnedDHCPv6PDTimerRuntime(t, mode)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), dhcpv6RuntimeChildEnv+"=1", dhcpv6RuntimeBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DHCPv6 timer daemon test: %v: %s", err, output)
	}
}

func runOwnedDHCPv6PDTimerRuntime(t *testing.T, mode dhcpv6TimerMode) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	topology := buildDHCPv6PDRuntime(t, "solicit")
	observations := startDHCPv6TimerServer(t, mode)
	testenv.SetRuntimeNamespace(t, topology.gateway)
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpv6RuntimeBinaryEnv),
		topology.configPath,
		topology.root,
		"dhcpv6pd-timers",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", dhcpv6TimerAddress, true)
	testenv.SetRuntimeNamespace(t, topology.provider)
	// Enable forwarding on the provider. Linux drops RA defaults when the neighbor stops
	// advertising the Router flag.
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/wan-vlan/forwarding",
		[]byte("1\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	testenv.AddMappedRuntimeRoute(t, dhcpv6TimerPrefix, "2001:db8:2::1", "wan-vlan")
	stopRouter := startDHCPv6RuntimeRouter(t, false)
	defer stopRouter()
	testenv.SetRuntimeNamespace(t, topology.gateway)
	waitDHCPv6RuntimeDefault(t, daemon)
	waitDHCPv6TimerTableDefault(t, daemon)
	if mode == dhcpv6TimerLateReply {
		assertDHCPv6TimerLeaseHeld(t, daemon, observations)
		return
	}
	assertDHCPv6TimerSolicitAfterExpiry(t, daemon, observations)
}

// Keep the address and default route through two valid lifetimes plus T1. Require at
// least two late renewal replies.
func assertDHCPv6TimerLeaseHeld(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	observations *dhcpv6TimerLog,
) {
	t.Helper()
	started := time.Now().Round(0)
	timer := time.NewTimer(2*dhcpv6TimerValid + dhcpv6TimerT1)
	defer timer.Stop()
	addresses := make(chan netlink.AddrUpdate)
	routes := make(chan netlink.RouteUpdate)
	stopAddresses := make(chan struct{})
	if err := netlink.AddrSubscribe(addresses, stopAddresses); err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(stopAddresses)
		for range addresses {
		}
	}()
	stopRoutes := make(chan struct{})
	if err := netlink.RouteSubscribe(routes, stopRoutes); err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(stopRoutes)
		for range routes {
		}
	}()
observe:
	for {
		if !dhcpv6TimerAddressReady() {
			t.Fatalf(
				"delegated address %s disappeared %s after the lease check started: messages=%v daemon=%s",
				dhcpv6TimerAddress,
				time.Since(started),
				observations.snapshot(),
				testenv.RuntimeLogTail(t, daemon, 40),
			)
		}
		if !dhcpv6TimerTableDefault() {
			t.Fatalf(
				"WAN table default disappeared %s after the lease check started: messages=%v daemon=%s",
				time.Since(started),
				observations.snapshot(),
				testenv.RuntimeLogTail(t, daemon, 40),
			)
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		select {
		case _, open := <-addresses:
			if !open {
				t.Fatal("address subscription closed")
			}
		case _, open := <-routes:
			if !open {
				t.Fatal("route subscription closed")
			}
		case err := <-observations.failed:
			t.Fatal(err)
		case <-timer.C:
			break observe
		}
	}
	lateReplies := 0
	solicits := 0
	for _, observation := range observations.snapshot() {
		if observation.received.Before(started) {
			continue
		}
		switch observation.messageType {
		case dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
			if !observation.replyWriteStarted.IsZero() &&
				observation.replyWriteStarted.Sub(observation.received) >= dhcpv6TimerReplyDelay {
				lateReplies++
			}
		case dhcpv6.MessageTypeSolicit:
			solicits++
		}
	}
	if lateReplies < 2 || solicits != 0 {
		t.Fatalf(
			"lease did not stay renewed through late replies: late_replies=%d solicits=%d messages=%v",
			lateReplies,
			solicits,
			observations.snapshot(),
		)
	}
}

// Verify that the client waits until lease expiry before sending Solicit. The retry uses
// the same transaction ID and a later Elapsed Time.
func assertDHCPv6TimerSolicitAfterExpiry(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	observations *dhcpv6TimerLog,
) {
	t.Helper()
	request := observations.wait(
		t,
		dhcpv6TimerValid,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeRequest && observation.answered
		},
	)
	earliestExpiry := request.replyWriteStarted.Add(dhcpv6TimerValid)
	latestExpiry := request.replyWriteCompleted.Add(dhcpv6TimerValid)
	if latestExpiry.Before(earliestExpiry) {
		t.Fatalf("Reply wall clock moved backward during write: start=%s completion=%s",
			request.replyWriteStarted, request.replyWriteCompleted)
	}
	first := observations.wait(
		t,
		time.Until(latestExpiry)+dhcpv6TimerSolicitDelay+dhcpv6TimerScheduleMargin,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeSolicit &&
				observation.received.After(request.received)
		},
	)
	if first.received.Before(earliestExpiry) {
		t.Fatalf("Solicit at %s preceded the earliest possible lease expiry at %s", first.received, earliestExpiry)
	}
	if first.received.Before(latestExpiry) {
		t.Fatalf(
			"cannot establish whether Solicit at %s followed lease expiry: expiry bounds=[%s, %s], Reply write start=%s completion=%s",
			first.received, earliestExpiry, latestExpiry, request.replyWriteStarted, request.replyWriteCompleted,
		)
	}
	second := observations.wait(
		t,
		dhcpv6TimerSolicitMaxRT+dhcpv6TimerScheduleMargin,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeSolicit &&
				observation.received.After(first.received)
		},
	)
	gap := second.received.Sub(first.received)
	if second.transactionID != first.transactionID || second.elapsed <= first.elapsed ||
		gap < dhcpv6TimerSolicitDelay-dhcpv6TimerScheduleMargin || gap > dhcpv6TimerSolicitMaxRT+dhcpv6TimerScheduleMargin {
		t.Fatalf(
			"Solicit retransmission broke RFC 8415 timing: first=%+v second=%+v gap=%s",
			first,
			second,
			gap,
		)
	}
	observations.wait(
		t,
		dhcpv6TimerSolicitMaxRT+dhcpv6TimerScheduleMargin,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeRequest && observation.answered &&
				observation.received.After(second.received)
		},
	)
	waitDHCPv6RuntimeAddress(t, daemon, dhcpv6TimerAddress)
}

func waitDHCPv6TimerTableDefault(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if dhcpv6TimerTableDefault() {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	routes, err := netlink.RouteListFiltered(
		netlink.FAMILY_V6,
		&netlink.Route{Table: dhcpv6TimerWANTable},
		netlink.RT_FILTER_TABLE,
	)
	t.Fatalf(
		"WAN table IPv6 default missing: routes=%v err=%v daemon=%s",
		routes,
		err,
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}

func dhcpv6TimerTableDefault() bool {
	routes, err := netlink.RouteListFiltered(
		netlink.FAMILY_V6,
		&netlink.Route{Table: dhcpv6TimerWANTable},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return false
	}
	for _, route := range routes {
		if route.Dst == nil || route.Dst.String() == "::/0" {
			return true
		}
	}
	return false
}

func dhcpv6TimerAddressReady() bool {
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		return false
	}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if address.IPNet.String() == dhcpv6TimerAddress && address.Flags&unix.IFA_F_TENTATIVE == 0 {
			return true
		}
	}
	return false
}

const (
	dhcpv6WakeSolicitMaxRT = 60
	dhcpv6WakeSolicitBound = 5 * time.Second
)

func TestOwnedDHCPv6PDSolicitWakeRuntime(t *testing.T) {
	if os.Getenv(dhcpv6RuntimeChildEnv) == "1" {
		runOwnedDHCPv6PDSolicitWakeRuntime(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), dhcpv6RuntimeChildEnv+"=1", dhcpv6RuntimeBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DHCPv6 Solicit wake daemon test: %v: %s", err, output)
	}
}

// A managed router advertisement starts a new Solicit exchange on the provider link.
func runOwnedDHCPv6PDSolicitWakeRuntime(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	topology := buildDHCPv6PDRuntime(t, "solicit")
	answering := &atomic.Bool{}
	observations := startDHCPv6WakeServer(t, answering)
	testenv.SetRuntimeNamespace(t, topology.gateway)
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpv6RuntimeBinaryEnv),
		topology.configPath,
		topology.root,
		"dhcpv6pd-solicit-wake",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	first := observations.wait(
		t,
		15*time.Second,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeSolicit
		},
	)
	answering.Store(true)
	testenv.SetRuntimeNamespace(t, topology.provider)
	advertised := sendDHCPv6WakeAdvertisement(t)
	testenv.SetRuntimeNamespace(t, topology.gateway)
	solicit := observations.wait(
		t,
		dhcpv6WakeSolicitBound,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeSolicit &&
				observation.transactionID != first.transactionID &&
				observation.received.After(advertised)
		},
	)
	t.Logf(
		"Solicit arrived %s after the managed router advertisement",
		solicit.received.Sub(advertised),
	)
	observations.wait(
		t,
		dhcpv6WakeSolicitBound,
		func(observation dhcpv6TimerObservation) bool {
			return observation.messageType == dhcpv6.MessageTypeRequest && observation.answered &&
				observation.received.After(advertised)
		},
	)
	waitDHCPv6RuntimeAddress(t, daemon, dhcpv6TimerAddress)
}

func startDHCPv6WakeServer(t *testing.T, answering *atomic.Bool) *dhcpv6TimerLog {
	t.Helper()
	listener, err := net.ListenPacket("udp6", "[::]:547")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	link, err := net.InterfaceByName("wan-vlan")
	if err != nil {
		t.Fatal(err)
	}
	if err := ipv6.NewPacketConn(listener).JoinGroup(
		link,
		&net.UDPAddr{IP: net.ParseIP("ff02::1:2")},
	); err != nil {
		t.Fatal(err)
	}
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 2})
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, err := net.ParseCIDR(dhcpv6TimerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	observations := &dhcpv6TimerLog{changed: make(chan struct{}, 1)}
	go func() {
		var first *dhcpv6.TransactionID
		buffer := make([]byte, 1500)
		for {
			count, peer, err := listener.ReadFrom(buffer)
			if err != nil {
				return
			}
			request, err := dhcpv6.MessageFromBytes(buffer[:count])
			if err != nil || request.Options.ClientID() == nil || len(request.Options.IAPD()) != 1 {
				continue
			}
			received := time.Now()
			observation := dhcpv6TimerObservation{
				messageType:   request.MessageType,
				transactionID: request.TransactionID,
				elapsed:       dhcpv6TimerElapsed(request),
				received:      received,
				answered:      false,
			}
			switch request.MessageType {
			case dhcpv6.MessageTypeSolicit:
				if first == nil {
					first = &request.TransactionID
				}
				if request.TransactionID == *first || !answering.Load() {
					observations.add(observation)
					continue
				}
			case dhcpv6.MessageTypeRequest:
			case dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
				observations.add(observation)
				continue
			default:
				continue
			}
			response := dhcpv6TimerResponse(request, serverID, prefix)
			response.AddOption(&dhcpv6.OptionGeneric{
				OptionCode: dhcpv6.OptionSolMaxRT,
				OptionData: []byte{0, 0, 0, dhcpv6WakeSolicitMaxRT},
			})
			observation.answered = true
			observations.add(observation)
			_, _ = listener.WriteTo(response.ToBytes(), peer)
		}
	}()
	return observations
}

func sendDHCPv6WakeAdvertisement(t *testing.T) time.Time {
	t.Helper()
	link, err := net.InterfaceByName("wan-vlan")
	if err != nil {
		t.Fatal(err)
	}
	connection, _, err := ndp.Listen(link, ndp.LinkLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	advertisement := &ndp.RouterAdvertisement{
		RouterLifetime:       30 * time.Minute,
		ManagedConfiguration: true,
	}
	sent := time.Now()
	if err := connection.WriteTo(advertisement, nil, netip.MustParseAddr("ff02::1")); err != nil {
		t.Fatal(err)
	}
	return sent
}
