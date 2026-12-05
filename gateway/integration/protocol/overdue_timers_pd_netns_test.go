//go:build linux && protocol

package protocol_test

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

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
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpv6TimerAddress, true)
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
		time.Until(earliestExpiry)+dhcpv6TimerSolicitDelay+dhcpv6TimerScheduleMargin,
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
	link, err := netlink.LinkByName("enatt0")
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
