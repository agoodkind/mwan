//go:build firewall

package firewall_test

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/integration/internal/testenv"
)

const bgpRuntimeSecondHome = "2001:db8:b01:ff::/64"

func TestBGPBackupSetsDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runBGPBackupSetsDaemonRuntime)
}

func runBGPBackupSetsDaemonRuntime(t *testing.T, run *testenv.BgpRuntimeRun) {
	defaultRoute := netip.MustParsePrefix("::/0")
	home := netip.MustParsePrefix(testenv.BgpRuntimeHome)
	secondHome := netip.MustParsePrefix(bgpRuntimeSecondHome)
	first := testenv.BgpRuntimeDirectProvider(
		testenv.BgpRuntimeLocalASN,
		testenv.BgpRuntimeRemoteASN,
		defaultRoute.String(),
	)
	second := testenv.BgpRuntimeProvider{
		Id:           "second",
		Device:       "enbgp1",
		RouterDevice: "rtr-b",
		Network:      "2001:db8:c",
		Table:        300,
		Mark:         3,
		Tier:         0,
		Metric:       310,
		LocalASN:     testenv.BgpRuntimeLocalASN,
		RemoteASN:    testenv.BgpRuntimeRemoteASN,
		Learned:      defaultRoute,
		Exports:      nil,
		Session:      true,
	}
	reserve := testenv.BgpRuntimeProvider{
		Id:           "reserve",
		Device:       "enbgp2",
		RouterDevice: "rtr-c",
		Network:      "2001:db8:d",
		Table:        600,
		Mark:         4,
		Tier:         1,
		Metric:       320,
		LocalASN:     testenv.BgpRuntimeLocalASN,
		RemoteASN:    testenv.BgpRuntimeRemoteASN,
		Learned:      defaultRoute,
		Session:      true,
		Exports: []testenv.BgpRuntimeExport{
			{Prefix: testenv.BgpRuntimeHome, BackupFor: first.Id},
			{Prefix: bgpRuntimeSecondHome, BackupFor: second.Id},
		},
	}
	providers := []testenv.BgpRuntimeProvider{first, second, reserve}
	run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway, providers...)
	testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir, providers...)
	daemon := run.Start(t, "bgp-backup-sets")
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	for _, provider := range providers {
		run.StartRouter(t, provider).Announce(t, defaultRoute, provider.Peer())
	}
	for _, provider := range providers {
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			provider.Device,
			"ipv6",
			"ready",
			"ready",
			testenv.TunnelRuntimeRecoverWindow,
		)
	}
	reserveRouter := run.Routers[reserve.Id]
	testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, reserveRouter)

	lost := []struct {
		provider testenv.BgpRuntimeProvider
		prefix   netip.Prefix
	}{
		{provider: first, prefix: home},
		{provider: second, prefix: secondHome},
	}
	for _, loss := range lost {
		router := run.Routers[loss.provider.Id]
		router.DeleteNeighbor(t)
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			loss.provider.Device,
			"ipv6",
			"not-ready",
			"not-ready",
			testenv.TunnelRuntimeFailureWindow,
		)
		testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, reserveRouter, loss.prefix)
		testenv.RequireBGPRuntimeFamily(t, run.Read, reserve.Device, "ready", "ready")

		router.AddNeighbor(t)
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			loss.provider.Device,
			"ipv6",
			"ready",
			"ready",
			testenv.TunnelRuntimeRecoverWindow,
		)
		testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, reserveRouter)
	}
}

func TestBGPDirectDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(
		t,
		func(t *testing.T, run *testenv.BgpRuntimeRun) {
			provider := testenv.BgpRuntimeDirectProvider(
				testenv.BgpRuntimeLocalASN,
				testenv.BgpRuntimeRemoteASN,
				"::/0",
			)
			daemon := runBGPDirectDaemonRuntime(t, run, provider)
			testBGPDirectCrashAndRemoval(t, run, daemon, provider)
		},
	)
}

func TestBGPDirectIBGPDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(
		t,
		func(t *testing.T, run *testenv.BgpRuntimeRun) {
			runBGPDirectDaemonRuntime(
				t,
				run,
				testenv.BgpRuntimeDirectProvider(
					testenv.BgpRuntimeLocalASN,
					testenv.BgpRuntimeLocalASN,
					"2001:db8:a:99::/64",
				),
			)
		},
	)
}

func runBGPDirectDaemonRuntime(
	t *testing.T,
	run *testenv.BgpRuntimeRun,
	provider testenv.BgpRuntimeProvider,
) *testenv.RuntimeDaemon {
	provider.RestartTime = testenv.BgpRuntimeRestartTime
	run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway, provider)
	testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir, provider)
	daemon := run.Start(t, "bgp-first")
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	testenv.BgpRuntimeBecomesReady(t, run, daemon, provider)
	testenv.RequireBGPRuntimeExchange(t, run, daemon, provider)
	testenv.BgpRuntimePeerLoss(t, run, daemon, provider)
	testenv.BgpRuntimeForwardingLoss(t, run, daemon, provider)
	return testenv.BgpRuntimeGracefulRestart(t, run, daemon, provider)
}

func testBGPDirectCrashAndRemoval(
	t *testing.T,
	run *testenv.BgpRuntimeRun,
	daemon *testenv.RuntimeDaemon,
	provider testenv.BgpRuntimeProvider,
) {
	t.Helper()
	testenv.KillOwnedRuntimeDaemon(t, daemon)
	if !testenv.BgpRuntimeGatewayRoute(t, provider.Device, provider.Learned) {
		t.Fatalf("gateway lost %s when the daemon was killed", provider.Learned)
	}
	restarted := run.Start(t, "bgp-after-crash")
	testenv.WaitTunnelRuntimeFamily(
		t,
		restarted,
		run.Read,
		provider.Device,
		"ipv6",
		"ready",
		"ready",
		testenv.TunnelRuntimeRecoverWindow,
	)
	router := run.Routers[provider.Id]
	testenv.WaitBGPRuntimeReceived(
		t,
		restarted,
		run.Read,
		router,
		netip.MustParsePrefix(testenv.BgpRuntimeHome),
	)
	testenv.RequireBGPRuntimeExchange(t, run, restarted, provider)

	testenv.KillOwnedRuntimeDaemon(t, restarted)
	if !testenv.BgpRuntimeGatewayRoute(t, provider.Device, provider.Learned) {
		t.Fatalf("gateway lost %s before session removal", provider.Learned)
	}
	provider.Session = false
	testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir, provider)
	removed := run.Start(t, "bgp-without-session")
	testenv.WaitBGPRuntimeGatewayRoute(
		t,
		removed,
		run.Read,
		provider.Device,
		provider.Learned,
		false,
	)
	testenv.WaitTunnelRuntimeFamily(
		t,
		removed,
		run.Read,
		provider.Device,
		"ipv6",
		"not-ready",
		"not-ready",
		testenv.TunnelRuntimeRecoverWindow,
	)
	testenv.WaitBGPRuntimeReceived(t, removed, run.Read, router)
	testenv.RequireBGPRuntimeIPv4(t, run, removed)
}

type bgpRepeatedSession struct {
	device  string
	learned netip.Prefix
	router  *testenv.BgpRuntimeRouter
}

func TestBGPRepeatedASNDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runBGPRepeatedASNDaemonRuntime)
}

func addBGPRepeatedDirectProvider(
	t *testing.T,
	run *testenv.BgpRuntimeRun,
	provider testenv.BgpRuntimeProvider,
) {
	t.Helper()
	router := testenv.NewRuntimePeer(
		t,
		run.Gateway,
		provider.Device,
		provider.RouterDevice,
		[]string{provider.Local().String() + "/64"},
		[]string{provider.Peer().String() + "/64"},
		"",
	)
	remote := testenv.NewTunnelRuntimeNamespace(t)
	t.Cleanup(func() { _ = router.Namespace.Close() })
	t.Cleanup(func() { _ = remote.Close() })
	testenv.LinkTunnelRuntimeNamespaces(
		t,
		router.Namespace,
		provider.RouterDevice+"-far",
		[]string{provider.Network + ":99::1/64"},
		remote,
		"remote-host",
		[]string{provider.RemoteClient() + "/64"},
	)
	testenv.AddRuntimeDefault(t, "remote-host", provider.Network+":99::1")
	testenv.SetRuntimeNamespace(t, router.Namespace)
	testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
	testenv.SetRuntimeNamespace(t, run.Gateway)
	run.Topology.Routers[provider.Id], run.Topology.Remotes[provider.Id] = router.Namespace, remote
}

func requireBGPRepeatedIntact(
	t *testing.T,
	run *testenv.BgpRuntimeRun,
	session bgpRepeatedSession,
	since time.Time,
) {
	t.Helper()
	entry, found := testenv.ReadBGPRuntimeInterface(run.Read, session.device)
	if !found || len(entry.V6.Ownership.Sessions) != 1 {
		t.Fatalf(
			"%s publishes the sessions %+v, want one session",
			session.device,
			entry.V6.Ownership.Sessions,
		)
	}
	published := entry.V6.Ownership.Sessions[0]
	if !published.Established ||
		!slices.Equal(published.Accepted, []string{session.learned.String()}) {
		t.Fatalf(
			"%s session = %+v, want an established state and the accepted prefix %s",
			session.device,
			published,
			session.learned,
		)
	}
	if !testenv.BgpRuntimeGatewayRoute(t, session.device, session.learned) {
		t.Fatalf("gateway has no BGP route to %s on %s", session.learned, session.device)
	}
	if received := session.router.Received(t); !slices.Equal(
		received,
		[]netip.Prefix{netip.MustParsePrefix(testenv.BgpRuntimeHome)},
	) {
		t.Fatalf(
			"router of %s received %v, want %s",
			session.device,
			received,
			testenv.BgpRuntimeHome,
		)
	}
	testenv.RequireBGPRuntimeIPv6Unchanged(t, run.Read, session.device, since)
}

func runBGPRepeatedASNDaemonRuntime(t *testing.T, run *testenv.BgpRuntimeRun) {
	home := netip.MustParsePrefix(testenv.BgpRuntimeHome)
	vpsAddress := netip.MustParseAddr(testenv.TunnelRuntimeInnerRemote)
	direct := testenv.BgpRuntimeProvider{
		Id:           "direct",
		Device:       "enbgp1",
		RouterDevice: "rtr-b",
		Network:      "2001:db8:c",
		Table:        300,
		Mark:         3,
		Tier:         0,
		Metric:       310,
		LocalASN:     testenv.BgpRuntimeLocalASN,
		RemoteASN:    testenv.BgpRuntimeRemoteASN,
		Learned:      netip.MustParsePrefix("2001:db8:c:99::/64"),
		Exports:      []testenv.BgpRuntimeExport{{Prefix: testenv.BgpRuntimeHome, BackupFor: ""}},
		Session:      true,
	}
	topology := testenv.BuildBGPUpstreamRuntime(t, run)
	testenv.RemoveTunnelRuntimeReturnRoute(t, topology.TunnelRuntimeTopology)
	testenv.SetRuntimeNamespace(t, topology.Endpoint)
	testenv.AddRuntimeDefault(t, testenv.BgpUpstreamVPSDevice, testenv.BgpUpstreamAddress)
	testenv.SetRuntimeNamespace(t, run.Gateway)
	addBGPRepeatedDirectProvider(t, run, direct)
	testenv.WriteBGPTunnelRuntimeNetwork(
		t,
		run.NetworkDir,
		testenv.BgpTunnelRuntimeSession{
			Peer:      testenv.TunnelRuntimeInnerRemote,
			RemoteASN: testenv.BgpRuntimeRemoteASN,
			Tier:      1,
		},
		direct,
	)
	daemon := run.Start(t, "bgp-repeated")
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)

	directRouter := run.StartRouter(t, direct)
	directRouter.Announce(t, direct.Learned, direct.Peer())
	tunnelRouter := testenv.StartBGPRuntimeRouter(
		t,
		topology.Endpoint,
		"far6in4",
		"198.51.100.1",
		testenv.BgpRuntimeRemoteASN,
		vpsAddress,
		netip.MustParseAddr(testenv.TunnelRuntimeInnerLocal),
		testenv.BgpRuntimeLocalASN,
	)
	tunnelRouter.Announce(t, netip.MustParsePrefix("::/0"), vpsAddress)
	sessions := []bgpRepeatedSession{
		{device: direct.Device, learned: direct.Learned, router: directRouter},
		{
			device:  testenv.TunnelRuntimeDevice,
			learned: netip.MustParsePrefix("::/0"),
			router:  tunnelRouter,
		},
	}
	ready := func(session bgpRepeatedSession) {
		t.Helper()
		testenv.WaitBGPRuntimeSession(
			t,
			daemon,
			run.Read,
			session.device,
			"an established state and the accepted prefix",
			func(published testenv.BgpRuntimeSession) bool {
				return published.Established &&
					slices.Equal(published.Accepted, []string{session.learned.String()})
			},
		)
		testenv.WaitBGPRuntimeGatewayRoute(
			t,
			daemon,
			run.Read,
			session.device,
			session.learned,
			true,
		)
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			session.device,
			"ipv6",
			"ready",
			"ready",
			testenv.TunnelRuntimeRecoverWindow,
		)
		testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, session.router, home)
	}
	for _, session := range sessions {
		ready(session)
	}
	testenv.RequireBGPRuntimeExchange(t, run, daemon, direct)

	for index, lost := range sessions {
		other := sessions[1-index]
		since := time.Now()
		lost.router.DeleteNeighbor(t)
		testenv.WaitBGPRuntimeSession(
			t,
			daemon,
			run.Read,
			lost.device,
			"no established state",
			func(published testenv.BgpRuntimeSession) bool {
				return !published.Established && len(published.Accepted) == 0
			},
		)
		testenv.WaitBGPRuntimeReason(
			t,
			daemon,
			run.Read,
			lost.device,
			since,
			testenv.BgpRuntimeNotEstablished,
		)
		testenv.WaitBGPRuntimeGatewayRoute(t, daemon, run.Read, lost.device, lost.learned, false)
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			lost.device,
			"ipv6",
			"not-ready",
			"not-ready",
			testenv.TunnelRuntimeRecoverWindow,
		)
		requireBGPRepeatedIntact(t, run, other, since)
		testenv.RequireBGPRuntimeIPv4(t, run, daemon)

		lost.router.AddNeighbor(t)
		ready(lost)
		requireBGPRepeatedIntact(t, run, other, since)
	}
	testenv.RequireBGPRuntimeExchange(t, run, daemon, direct)
}

func TestBGPBackupDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runBGPBackupDaemonRuntime)
}

func runBGPBackupDaemonRuntime(t *testing.T, run *testenv.BgpRuntimeRun) {
	defaultRoute := netip.MustParsePrefix("::/0")
	home := netip.MustParsePrefix(testenv.BgpRuntimeHome)
	primary := testenv.BgpRuntimeDirectProvider(
		testenv.BgpRuntimeLocalASN,
		testenv.BgpRuntimeRemoteASN,
		defaultRoute.String(),
	)
	backup := testenv.BgpRuntimeProvider{
		Id:           "reserve",
		Device:       "enbgp1",
		RouterDevice: "rtr-b",
		Network:      "2001:db8:c",
		Table:        300,
		Mark:         3,
		Tier:         1,
		Metric:       310,
		LocalASN:     testenv.BgpRuntimeLocalASN,
		RemoteASN:    testenv.BgpRuntimeRemoteASN,
		Learned:      defaultRoute,
		Exports: []testenv.BgpRuntimeExport{
			{Prefix: testenv.BgpRuntimeHome, BackupFor: primary.Id},
		},
		Session: true,
	}
	run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway, primary, backup)
	testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir, primary, backup)
	if err := os.WriteFile(
		filepath.Join(run.Root, testenv.BgpRuntimeStateFile),
		[]byte("{corrupt"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	daemon := run.Start(t, "bgp-backup")
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	primaryRouter := run.StartRouter(t, primary)
	backupRouter := run.StartRouter(t, backup)
	primaryRouter.Announce(t, defaultRoute, primary.Peer())
	backupRouter.Announce(t, defaultRoute, backup.Peer())

	established := func(session testenv.BgpRuntimeSession) bool {
		return session.Established && len(session.Accepted) == 1
	}
	for _, provider := range []testenv.BgpRuntimeProvider{primary, backup} {
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			provider.Device,
			"ipv6",
			"ready",
			"ready",
			testenv.TunnelRuntimeRecoverWindow,
		)
		testenv.WaitBGPRuntimeSession(
			t,
			daemon,
			run.Read,
			provider.Device,
			"an established state",
			established,
		)
		testenv.WaitBGPRuntimeGatewayRoute(t, daemon, run.Read, provider.Device, defaultRoute, true)
	}
	testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, primaryRouter, home)
	testenv.RequireBGPRuntimeIPv4(t, run, daemon)
	testenv.WaitBGPRuntimeSession(
		t,
		daemon,
		run.Read,
		primary.Device,
		"the advertised home prefix",
		func(session testenv.BgpRuntimeSession) bool {
			return len(session.Advertised) == 1
		},
	)
	testenv.WaitBGPRuntimeSession(
		t,
		daemon,
		run.Read,
		backup.Device,
		"no advertised prefix",
		func(session testenv.BgpRuntimeSession) bool {
			return session.Established && len(session.Advertised) == 0
		},
	)
	testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, backupRouter)

	primaryRouter.DeleteNeighbor(t)
	testenv.WaitTunnelRuntimeFamily(
		t,
		daemon,
		run.Read,
		primary.Device,
		"ipv6",
		"not-ready",
		"not-ready",
		testenv.TunnelRuntimeFailureWindow,
	)
	testenv.WaitBGPRuntimeSession(
		t,
		daemon,
		run.Read,
		primary.Device,
		"no established state",
		func(session testenv.BgpRuntimeSession) bool {
			return !session.Established && len(session.Accepted) == 0
		},
	)
	testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, backupRouter, home)
	testenv.WaitBGPRuntimeSession(
		t,
		daemon,
		run.Read,
		backup.Device,
		"an established state and the advertised home prefix",
		func(session testenv.BgpRuntimeSession) bool {
			return established(session) && len(session.Advertised) == 1
		},
	)
	testenv.RequireBGPRuntimeFamily(t, run.Read, backup.Device, "ready", "ready")
	testenv.WaitBGPRuntime(
		t,
		daemon,
		run.Read,
		"home route on the backup router only",
		testenv.TunnelRuntimeFailureWindow,
		func() bool {
			return backupRouter.KernelRoute(t, home) && !primaryRouter.KernelRoute(t, home)
		},
	)

	primaryRouter.AddNeighbor(t)
	testenv.WaitTunnelRuntimeFamily(
		t,
		daemon,
		run.Read,
		primary.Device,
		"ipv6",
		"ready",
		"ready",
		testenv.TunnelRuntimeRecoverWindow,
	)
	testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, primaryRouter, home)
	testenv.WaitBGPRuntimeReceived(t, daemon, run.Read, backupRouter)
	testenv.WaitBGPRuntimeSession(
		t,
		daemon,
		run.Read,
		backup.Device,
		"an established state and no advertised prefix",
		func(session testenv.BgpRuntimeSession) bool {
			return established(session) && len(session.Advertised) == 0
		},
	)
}

const bgpRuntimeOutsidePort = 18182

func TestBGPSpecificPrefixDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runBGPSpecificPrefixDaemonRuntime)
}

func runBGPSpecificPrefixDaemonRuntime(t *testing.T, run *testenv.BgpRuntimeRun) {
	defaultRoute := netip.MustParsePrefix("::/0")
	specific := testenv.BgpRuntimeDirectProvider(
		testenv.BgpRuntimeLocalASN,
		testenv.BgpRuntimeLocalASN,
		"2001:db8:a:99::/64",
	)
	other := testenv.BgpRuntimeProvider{
		Id:           "other",
		Device:       "enbgp1",
		RouterDevice: "rtr-b",
		Network:      "2001:db8:c",
		Table:        300,
		Mark:         3,
		Tier:         1,
		Metric:       310,
		LocalASN:     testenv.BgpRuntimeLocalASN,
		RemoteASN:    testenv.BgpRuntimeRemoteASN,
		Learned:      defaultRoute,
		Exports:      []testenv.BgpRuntimeExport{{Prefix: testenv.BgpRuntimeHome, BackupFor: ""}},
		Session:      true,
	}
	run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway, specific, other)
	testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir, specific, other)
	daemon := run.Start(t, "bgp-specific")
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	providers := []testenv.BgpRuntimeProvider{specific, other}
	for _, provider := range providers {
		run.StartRouter(t, provider).Announce(t, provider.Learned, provider.Peer())
	}
	for _, provider := range providers {
		testenv.WaitTunnelRuntimeFamily(
			t,
			daemon,
			run.Read,
			provider.Device,
			"ipv6",
			"ready",
			"ready",
			testenv.TunnelRuntimeRecoverWindow,
		)
	}
	testenv.WaitBGPRuntimeReceived(
		t,
		daemon,
		run.Read,
		run.Routers[other.Id],
		netip.MustParsePrefix(testenv.BgpRuntimeHome),
	)
	testenv.RequireBGPRuntimeExchange(t, run, daemon, specific)

	testenv.SetRuntimeNamespace(t, run.Topology.Remotes[other.Id])
	destination := net.JoinHostPort(other.RemoteClient(), strconv.Itoa(bgpRuntimeOutsidePort))
	listener, err := net.Listen("tcp6", destination)
	if err != nil {
		t.Fatalf("listen on %s: %v", destination, err)
	}
	defer func() { _ = listener.Close() }()
	testenv.SetRuntimeNamespace(t, run.Topology.Client)
	local, err := net.ResolveTCPAddr("tcp6", net.JoinHostPort(testenv.TunnelRuntimeClientV6, "0"))
	if err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{LocalAddr: local, Timeout: testenv.TunnelRuntimeFailureWindow}
	connection, err := dialer.Dial("tcp6", destination)
	testenv.SetRuntimeNamespace(t, run.Gateway)
	if err == nil {
		_ = connection.Close()
		t.Fatalf("the internal client connected to %s through another provider", destination)
	}
	if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EHOSTUNREACH) {
		t.Fatalf("dial %s: %v, want an ICMPv6 unreachable error", destination, err)
	}
	if tcpListener, isTCP := listener.(*net.TCPListener); isTCP {
		_ = tcpListener.SetDeadline(time.Now().Add(time.Second))
	}
	if accepted, acceptErr := listener.Accept(); acceptErr == nil {
		_ = accepted.Close()
		t.Fatalf("a connection arrived at %s through another provider", destination)
	}
}
