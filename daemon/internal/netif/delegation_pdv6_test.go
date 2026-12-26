package netif

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
	"github.com/mdlayher/ndp"
	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
)

func TestDeclineAddressWaitsForQueueCapacity(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			address := netip.MustParseAddr("2001:db8::4")
			var client DHCPv6PDClient
			client.lease.Addresses = []DelegatedAddress{
				{Address: address, PreferredUntil: time.Time{}, ValidUntil: time.Time{}},
			}
			client.declines = make(chan netip.Addr, 1)
			client.pending = make(map[netip.Addr]bool)
			client.declines <- netip.MustParseAddr("2001:db8::5")
			result := make(chan bool, 1)
			go func() {
				result <- client.DeclineAddress(address)
			}()
			synctest.Wait()
			select {
			case accepted := <-result:
				t.Fatalf("full queue returned before capacity was available: accepted=%t", accepted)
			default:
			}

			lease := client.LastLease()
			if len(lease.Addresses) != 1 || lease.Addresses[0].Address != address {
				t.Fatalf("client lease changed while decline waited: %+v", lease)
			}

			<-client.declines
			if !<-result {
				t.Fatal("decline was rejected after queue capacity became available")
			}
		},
	)
}

func TestDHCPv6RestartConfirmRetransmission(t *testing.T) {
	testDHCPv6RestartRetransmission(t, false)
}

func TestDHCPv6RestartRebindRetransmission(t *testing.T) {
	testDHCPv6RestartRetransmission(t, true)
}

func dhcpv6RestartTestConfig(link *net.Interface, requestPrefix bool) DHCPv6PDConfig {
	now := time.Now()
	duid := []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 7}
	cached := &DHCPv6PDLease{
		LinkName:         link.Name,
		LinkIndex:        link.Index - 1,
		LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
		DUID:             bytes.Clone(duid),
		IAID:             19,
		IANAIAID:         17,
		ServerID:         []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 8},
		AcquiredAt:       now.Add(-time.Second),
		IANARenewAt:      now.Add(20 * time.Second),
		IANARebindAt:     now.Add(30 * time.Second),
		RequestAddress:   true,
		RequestPrefix:    requestPrefix,
		Addresses: []DelegatedAddress{
			{
				Address:        netip.MustParseAddr("2001:db8::100"),
				PreferredUntil: now.Add(35 * time.Second),
				ValidUntil:     now.Add(40 * time.Second),
			},
		},
	}
	if requestPrefix {
		cached.RenewAt = now.Add(20 * time.Second)
		cached.RebindAt = now.Add(30 * time.Second)
		cached.Prefixes = []DelegatedPrefix{
			{
				Prefix:         netip.MustParsePrefix("2001:db8:30::/56"),
				PreferredUntil: now.Add(35 * time.Second),
				ValidUntil:     now.Add(40 * time.Second),
			},
		}
	}

	return DHCPv6PDConfig{
		Iface:          link.Name,
		DUID:           duid,
		IAID:           cached.IAID,
		IANAIAID:       cached.IANAIAID,
		RequestAddress: true,
		RequestPrefix:  requestPrefix,
		CachedLease:    cached,
	}
}

type dhcpv6TestPacketConn struct {
	net.Conn
}

func (conn dhcpv6TestPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	n, err := conn.Read(packet)

	return n, conn.RemoteAddr(), err
}

func (conn dhcpv6TestPacketConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	return conn.Write(packet)
}

func testDHCPv6RestartRetransmission(t *testing.T, requestPrefix bool) {
	t.Helper()
	synctest.Test(
		t,
		func(t *testing.T) {
			now := time.Now()
			link := &net.Interface{
				Index:        2,
				Name:         "mwan-dhcpv6-test",
				HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7},
			}
			config := dhcpv6RestartTestConfig(link, requestPrefix)
			cached := config.CachedLease
			cached.IANARenewAt = now.Add(8 * time.Second)
			cached.IANARebindAt = now.Add(16 * time.Second)
			cached.Addresses[0].PreferredUntil = now.Add(20 * time.Second)
			cached.Addresses[0].ValidUntil = now.Add(24 * time.Second)
			if requestPrefix {
				cached.RenewAt = now.Add(4 * time.Second)
				cached.RebindAt = now.Add(8 * time.Second)
				cached.Prefixes[0].PreferredUntil = now.Add(12 * time.Second)
				cached.Prefixes[0].ValidUntil = now.Add(14 * time.Second)
			}

			recoveryClient, recoveryServer := net.Pipe()
			defer recoveryServer.Close()
			defer recoveryClient.Close()
			acquisitionClient, acquisitionServer := net.Pipe()
			defer acquisitionServer.Close()
			defer acquisitionClient.Close()

			for _, server := range []net.Conn{recoveryServer, acquisitionServer} {
				if err := server.SetDeadline(now.Add(35 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}

			connections := []net.Conn{recoveryClient, acquisitionClient}
			open := func(_ string, options ...nclient6.ClientOpt) (*nclient6.Client, error) {
				if len(connections) == 0 {
					return nil, net.ErrClosed
				}

				conn := connections[0]
				connections = connections[1:]

				return nclient6.NewWithConn(
					dhcpv6TestPacketConn{Conn: conn},
					link.HardwareAddr,
					options...,
				)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			client := &DHCPv6PDClient{
				declines:     make(chan netip.Addr, 1),
				done:         ctx.Done(),
				recoveryDone: make(chan struct{}),
				wake:         newDHCPv6WakeSource(testDHCPv6RAListener(nil)),
				Events:       make(chan struct{}, 1),
			}
			go client.run(
				ctx,
				log,
				dhcpv6Runtime{
					DHCPv6PDConfig: config,
					lookup:         func(string) (*net.Interface, error) { return link, nil },
					open:           open,
				},
			)
			assertDHCPv6RestartRetransmission(t, recoveryServer, client, cached)
			assertDHCPv6AcquisitionAfterRestartTimeout(t, acquisitionServer, client, cached)
		},
	)
}

func testDHCPv6RAListener(advertisements <-chan *ndp.RouterAdvertisement) dhcpv6RAListener {
	return func(
		ctx context.Context,
		_ *slog.Logger,
		_ string,
		receive func(*ndp.RouterAdvertisement),
	) {
		for {
			select {
			case <-ctx.Done():
				return
			case advertisement := <-advertisements:
				receive(advertisement)
			}
		}
	}
}

func TestDHCPv6SolicitWakesAfterDelegationExpires(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			link := &net.Interface{
				Name:         "wan0",
				Index:        2,
				HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7},
			}
			config := dhcpv6RestartTestConfig(link, true)
			lease := *config.CachedLease
			lease.LinkIndex = link.Index
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wire, server := net.Pipe()
			defer server.Close()
			transport, err := nclient6.NewWithConn(
				dhcpv6TestPacketConn{Conn: wire},
				link.HardwareAddr,
				dhcpv6TransportOptions()...,
			)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.Close()
			if err := server.SetReadDeadline(time.Now().Add(2 * time.Minute)); err != nil {
				t.Fatal(err)
			}

			advertisements := make(chan *ndp.RouterAdvertisement)
			client := &DHCPv6PDClient{
				lease:  lease,
				wake:   newDHCPv6WakeSource(testDHCPv6RAListener(advertisements)),
				Events: make(chan struct{}, 1),
			}
			go client.negotiate(ctx, slog.Default(), transport, config, link, lease, time.Minute)

			for {
				packet := readDHCPv6TestMessage(t, server)
				if packet.MessageType == dhcpv6.MessageTypeSolicit {
					break
				}

				if packet.MessageType != dhcpv6.MessageTypeRenew &&
					packet.MessageType != dhcpv6.MessageTypeRebind {
					t.Fatalf("unexpected packet before lease expiry: %s", packet.Summary())
				}
			}

			if time.Now().Before(
				latestDHCPv6Validity(lease),
			) || len(client.LastLease().Prefixes) != 0 {
				t.Fatal("client sent Solicit before its delegation expired")
			}

			retry := readDHCPv6TestMessage(t, server)
			advertisements <- &ndp.RouterAdvertisement{}
			next := readDHCPv6TestMessage(t, server)
			if next.MessageType != dhcpv6.MessageTypeSolicit ||
				next.TransactionID != retry.TransactionID {
				t.Fatalf(
					"router advertisement without M or O restarted Solicit: %s",
					next.Summary(),
				)
			}

			sent := time.Now()
			advertisements <- &ndp.RouterAdvertisement{ManagedConfiguration: true}
			restarted := readDHCPv6TestMessage(t, server)
			if restarted.MessageType != dhcpv6.MessageTypeSolicit ||
				restarted.TransactionID == next.TransactionID ||
				time.Since(sent) > time.Second {
				t.Fatalf(
					"managed router advertisement did not restart Solicit within one second: %s after %s",
					restarted.Summary(),
					time.Since(sent),
				)
			}

			cancel()
		},
	)
}

func assertDHCPv6RecoveryPending(t *testing.T, client *DHCPv6PDClient) {
	t.Helper()
	if lease := client.LastLease(); len(lease.Addresses) != 0 || len(lease.Prefixes) != 0 {
		t.Fatalf("client published a cached assignment before validation: %+v", lease)
	}

	select {
	case <-client.Events:
		t.Fatal("client published a lease during restart validation")
	case <-client.RecoveryDone():
		t.Fatal("recovery completed before restart validation")
	default:
	}
}

func assertDHCPv6RestartRequest(
	t *testing.T,
	request *dhcpv6.Message,
	cached *DHCPv6PDLease,
	requestPrefix bool,
) {
	t.Helper()
	clientID := request.Options.ClientID()
	if clientID == nil || !bytes.Equal(clientID.ToBytes(), cached.DUID) ||
		request.Options.ServerID() != nil {
		t.Fatalf("unexpected restart client or server ID: %s", request.Summary())
	}

	addresses := request.Options.IANA()
	if len(addresses) != 1 || binary.BigEndian.Uint32(addresses[0].IaId[:]) != cached.IANAIAID {
		t.Fatalf("unexpected restart IA_NA: %s", request.Summary())
	}

	assigned := addresses[0].Options.Addresses()
	if len(assigned) != 1 ||
		!assigned[0].IPv6Addr.Equal(net.IP(cached.Addresses[0].Address.AsSlice())) {
		t.Fatalf("restart request omitted cached address: %s", request.Summary())
	}

	prefixes := request.Options.IAPD()
	if !requestPrefix {
		if request.MessageType != dhcpv6.MessageTypeConfirm || len(prefixes) != 0 {
			t.Fatalf("expected Confirm without IA_PD: %s", request.Summary())
		}

		return
	}

	if request.MessageType != dhcpv6.MessageTypeRebind || len(prefixes) != 1 ||
		binary.BigEndian.Uint32(prefixes[0].IaId[:]) != cached.IAID {
		t.Fatalf("expected Rebind with cached IA_PD: %s", request.Summary())
	}

	delegated := prefixes[0].Options.Prefixes()
	if len(delegated) != 1 || delegated[0].Prefix.String() != cached.Prefixes[0].Prefix.String() {
		t.Fatalf("Rebind omitted cached prefix: %s", request.Summary())
	}
}

func assertDHCPv6RestartRetransmission(
	t *testing.T,
	server net.Conn,
	client *DHCPv6PDClient,
	cached *DHCPv6PDLease,
) {
	t.Helper()
	packet := make([]byte, 1500)
	var firstReceived, exchangeStarted, previousReceived time.Time
	var xid dhcpv6.TransactionID
	exchanges, transmissions := 0, 0
	sawConfirm := false

	for {
		n, err := server.Read(packet)
		if err == io.EOF {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		received := time.Now()
		message, err := dhcpv6.MessageFromBytes(packet[:n])
		if err != nil {
			t.Fatal(err)
		}

		assertDHCPv6RecoveryPending(t, client)
		if !received.Before(cached.Addresses[0].ValidUntil) {
			t.Fatalf("restart sent %s after cached address validity ended", message.MessageType)
		}

		prefixValid := cached.RequestPrefix && received.Before(cached.Prefixes[0].ValidUntil)
		assertDHCPv6RestartRequest(t, message, cached, prefixValid)
		sawConfirm = sawConfirm || message.MessageType == dhcpv6.MessageTypeConfirm
		if exchanges == 0 || xid != message.TransactionID {
			if exchanges == 0 {
				firstReceived = received
			}

			if exchanges == 1 {
				elapsed := received.Sub(firstReceived)
				if transmissions < 3 || elapsed < 9*time.Second || elapsed > 16*time.Second {
					t.Fatalf(
						"first restart exchange ended outside its bounds: transmissions=%d elapsed=%s",
						transmissions,
						elapsed,
					)
				}
			}

			exchanges++
			xid = message.TransactionID
			exchangeStarted = received
			transmissions = 0
		} else if exchanges == 1 {
			assertDHCPv6RestartRetryGap(t, transmissions, received.Sub(previousReceived))
		}

		option := message.GetOneOption(dhcpv6.OptionElapsedTime)
		const centisecond = 10 * time.Millisecond
		wantElapsed := uint16(received.Sub(exchangeStarted).Round(centisecond) / centisecond)
		if option == nil || len(option.ToBytes()) != 2 ||
			binary.BigEndian.Uint16(option.ToBytes()) != wantElapsed {
			t.Fatalf(
				"restart transmission did not report %d hundredths of a second: %s",
				wantElapsed,
				message.Summary(),
			)
		}

		previousReceived = received
		transmissions++
	}

	if exchanges != 1 {
		t.Fatalf(
			"restart should finish after one silent exchange: exchanges=%d time=%s saw_confirm=%t",
			exchanges,
			time.Now(),
			sawConfirm,
		)
	}

	if !cached.RequestPrefix && !sawConfirm {
		t.Fatal("address-only restart did not send Confirm")
	}

	if transmissions < 3 {
		t.Fatalf("first restart exchange had too few transmissions: %d", transmissions)
	}
}

func assertDHCPv6RestartRetryGap(t *testing.T, transmissions int, gap time.Duration) {
	t.Helper()
	switch {
	case transmissions == 1 && (gap < 700*time.Millisecond || gap > 1500*time.Millisecond):
		t.Fatalf("initial restart retransmission delay = %s", gap)
	case transmissions == 2 && (gap < 1500*time.Millisecond || gap > 2800*time.Millisecond):
		t.Fatalf("second restart retransmission delay = %s", gap)
	case transmissions > 2 && gap > 5*time.Second:
		t.Fatalf("restart retransmission exceeded MRT: %s", gap)
	}
}

func assertDHCPv6AcquisitionAfterRestartTimeout(
	t *testing.T,
	server net.Conn,
	client *DHCPv6PDClient,
	cached *DHCPv6PDLease,
) {
	t.Helper()
	synctest.Wait()

	select {
	case <-client.RecoveryDone():
	default:
		t.Fatal("recovery did not complete after silent restart exchange")
	}

	retained := client.LastLease()
	if len(retained.Addresses) != 1 ||
		retained.Addresses[0].Address != cached.Addresses[0].Address {
		t.Fatalf("client did not retain unexpired saved address on silence: %+v", retained)
	}

	if cached.RequestPrefix &&
		(len(retained.Prefixes) != 1 || retained.Prefixes[0].Prefix != cached.Prefixes[0].Prefix) {
		t.Fatalf("client did not retain unexpired saved prefix on silence: %+v", retained)
	}

	var solicit *dhcpv6.Message

	for {
		message := readDHCPv6TestMessage(t, server)
		if message.MessageType == dhcpv6.MessageTypeSolicit {
			solicit = message

			break
		}

		if message.MessageType != dhcpv6.MessageTypeRenew &&
			message.MessageType != dhcpv6.MessageTypeRebind {
			t.Fatalf(
				"expected Renew/Rebind/Solicit after silent restart, got %s",
				message.Summary(),
			)
		}
	}

	if lease := client.LastLease(); len(lease.Addresses) != 0 || len(lease.Prefixes) != 0 {
		t.Fatalf("client kept expired assignment after Solicit began: %+v", lease)
	}

	newAddress := netip.MustParseAddr("2001:db8::200")
	newPrefix := netip.MustParsePrefix("2001:db8:40::/56")
	clientID, err := dhcpv6.DUIDFromBytes(cached.DUID)
	if err != nil {
		t.Fatal(err)
	}

	serverID, err := dhcpv6.DUIDFromBytes(cached.ServerID)
	if err != nil {
		t.Fatal(err)
	}

	respond := func(request *dhcpv6.Message, messageType dhcpv6.MessageType) {
		t.Helper()
		response := &dhcpv6.Message{MessageType: messageType, TransactionID: request.TransactionID}
		dhcpv6.WithClientID(clientID)(response)
		dhcpv6.WithServerID(serverID)(response)
		var addressIAID [4]byte
		binary.BigEndian.PutUint32(addressIAID[:], cached.IANAIAID)
		addressAssociation := &dhcpv6.OptIANA{
			IaId: addressIAID,
			T1:   30 * time.Second,
			T2:   60 * time.Second,
		}
		addressAssociation.Options.Add(&dhcpv6.OptIAAddress{
			IPv6Addr:          net.IP(newAddress.AsSlice()),
			PreferredLifetime: 90 * time.Second,
			ValidLifetime:     120 * time.Second,
		})
		response.AddOption(addressAssociation)
		if cached.RequestPrefix {
			var prefixIAID [4]byte
			binary.BigEndian.PutUint32(prefixIAID[:], cached.IAID)
			prefixAssociation := &dhcpv6.OptIAPD{
				IaId: prefixIAID,
				T1:   30 * time.Second,
				T2:   60 * time.Second,
			}
			prefixAssociation.Options.Add(&dhcpv6.OptIAPrefix{
				Prefix:            prefixToIPNet(newPrefix),
				PreferredLifetime: 90 * time.Second,
				ValidLifetime:     120 * time.Second,
			})
			response.AddOption(prefixAssociation)
		}

		if _, err := server.Write(response.ToBytes()); err != nil {
			t.Fatal(err)
		}
	}
	respond(solicit, dhcpv6.MessageTypeAdvertise)
	request := readDHCPv6TestMessage(t, server)
	if request.MessageType != dhcpv6.MessageTypeRequest {
		t.Fatalf("expected Request after Advertise, got %s", request.Summary())
	}

	respond(request, dhcpv6.MessageTypeReply)
	synctest.Wait()
	lease := client.LastLease()
	if len(lease.Addresses) != 1 || lease.Addresses[0].Address != newAddress ||
		cached.RequestPrefix != (len(lease.Prefixes) == 1) ||
		(len(lease.Prefixes) != 0 && lease.Prefixes[0].Prefix != newPrefix) {
		t.Fatalf("ordinary acquisition published unexpected lease: %+v", lease)
	}
}

func readDHCPv6TestMessage(t *testing.T, server net.Conn) *dhcpv6.Message {
	t.Helper()
	packet := make([]byte, 1500)
	n, err := server.Read(packet)
	if err != nil {
		t.Fatal(err)
	}

	message, err := dhcpv6.MessageFromBytes(packet[:n])
	if err != nil {
		t.Fatal(err)
	}

	return message
}

func TestAddrUpdateToEventOtherIfaceFiltered(t *testing.T) {
	m := &Monitor{cfg: MonitorConfig{Iface: "eth0"}}
	upd := netlink.AddrUpdate{
		LinkIndex:   99,
		NewAddr:     true,
		LinkAddress: net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(24, 32)},
	}
	if got := m.addrUpdateToEvent(upd); got.Kind != EvUnknown {
		t.Fatalf("expected EvUnknown for foreign iface, got %s", got.Kind)
	}
}

func TestEventKindString(t *testing.T) {
	cases := map[EventKind]string{
		EvUnknown:      "unknown",
		EvRouteAdded:   "route-added",
		EvRouteDeleted: "route-deleted",
		EvAddrAdded:    "addr-added",
		EvAddrDeleted:  "addr-deleted",
		EvLinkUp:       "link-up",
		EvLinkDown:     "link-down",
	}
	for k, want := range cases {
		if got := k.String(); got != want {
			t.Errorf("EventKind(%d).String() = %q, want %q", k, got, want)
		}
	}
}

func TestLinkMatchesConnection_KindNamed(t *testing.T) {
	t.Parallel()

	connection := interfaceintent.Connection{
		ID:    connectionid.ID("named-1"),
		Name:  "ovsbr0",
		Owner: interfaceintent.OwnerMWAN,
		Link:  &interfaceintent.Link{Kind: interfaceintent.KindNamed},
	}

	cases := []struct {
		name  string
		link  netlink.Link
		conn  interfaceintent.Connection
		match bool
	}{
		{
			name:  "matching name without alias",
			link:  &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0"}},
			conn:  connection,
			match: true,
		},
		{
			name: "matching name with unrelated alias",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "ovs-internal"},
			},
			conn:  connection,
			match: true,
		},
		{
			name: "matching name with same connection alias",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:named-1"},
			},
			conn:  connection,
			match: true,
		},
		{
			name:  "different name",
			link:  &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ovsbr1"}},
			conn:  connection,
			match: false,
		},
		{
			name: "mwan alias belonging to different connection",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:other-1"},
			},
			conn:  connection,
			match: false,
		},
		{
			name: "mwan alias when connection ID is empty",
			link: &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{Name: "ovsbr0", Alias: "mwan-link:other-1"},
			},
			conn: interfaceintent.Connection{
				Name:  "ovsbr0",
				Owner: interfaceintent.OwnerMWAN,
				Link:  &interfaceintent.Link{Kind: interfaceintent.KindNamed},
			},
			match: false,
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()
				got := linkMatchesConnection(testCase.link, testCase.conn)
				if got != testCase.match {
					t.Fatalf("linkMatchesConnection = %v, want %v", got, testCase.match)
				}
			},
		)
	}
}

func TestReconcileLinkMACWriteAheadAndRollback(t *testing.T) {
	origApply := applyHardwareAddress
	t.Cleanup(func() {
		applyHardwareAddress = origApply
	})

	const (
		connectionID = "slave-1"
		initialMAC   = "02:00:5e:00:53:10"
		secondMAC    = "02:00:5e:00:53:20"
		thirdMAC     = "02:00:5e:00:53:30"
		fourthMAC    = "02:00:5e:00:53:40"
	)

	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "owned-links.json")
	reconciler := &OwnedLinkReconciler{
		statePath: statePath,
		bootID:    "boot-1",
		state: ownedLinkState{
			Virtuals: make(map[string]virtualRecord),
			Memberships: map[string]membershipRecord{
				connectionID: {
					SlaveMAC:    initialMAC,
					MasterName:  "br0",
					MasterBoot:  "boot-1",
					MasterIndex: 2,
				},
			},
		},
	}
	if err := reconciler.save(); err != nil {
		t.Fatalf("initial save: %v", err)
	}

	readDiskMAC := func() string {
		t.Helper()
		var persisted ownedLinkState
		if _, err := readOwnedJournal(statePath, &persisted); err != nil {
			t.Fatalf("readOwnedJournal: %v", err)
		}

		return persisted.Memberships[connectionID].SlaveMAC
	}

	parseMAC := func(raw string) net.HardwareAddr {
		t.Helper()
		parsed, err := net.ParseMAC(raw)
		if err != nil {
			t.Fatalf("ParseMAC(%q): %v", raw, err)
		}

		return parsed
	}

	var link netlink.Link = &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Index:        5,
			Name:         "slave0",
			HardwareAddr: parseMAC(initialMAC),
		},
	}

	// Write-ahead saves secondMAC to disk before applyHardwareAddress executes.
	observedDuringApply := ""
	applyHardwareAddress = func(target *netlink.Link, configured string) (bool, error) {
		observedDuringApply = readDiskMAC()
		*target = &netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{
				Index:        5,
				Name:         "slave0",
				HardwareAddr: parseMAC(configured),
			},
		}

		return true, nil
	}

	result := newOwnedLinkResult(connectionID, "slave0", OwnedLinkWaiting)
	if !reconciler.reconcileLinkMAC(connectionID, &link, secondMAC, &result) {
		t.Fatalf("reconcileLinkMAC success path failed: %+v", result)
	}

	if observedDuringApply != secondMAC {
		t.Fatalf(
			"disk SlaveMAC during applyHardwareAddress = %q, want %q",
			observedDuringApply,
			secondMAC,
		)
	}

	if got := readDiskMAC(); got != secondMAC {
		t.Fatalf("disk SlaveMAC after success = %q, want %q", got, secondMAC)
	}

	// Failure in applyHardwareAddress restores and re-saves the prior SlaveMAC.
	observedBeforeRollback := ""
	applyHardwareAddress = func(_ *netlink.Link, _ string) (bool, error) {
		observedBeforeRollback = readDiskMAC()

		return false, errors.New("kernel rejected hardware address")
	}

	result = newOwnedLinkResult(connectionID, "slave0", OwnedLinkWaiting)
	if reconciler.reconcileLinkMAC(connectionID, &link, thirdMAC, &result) {
		t.Fatal("reconcileLinkMAC returned true on applyHardwareAddress error")
	}

	if observedBeforeRollback != thirdMAC {
		t.Fatalf("disk SlaveMAC before rollback = %q, want %q", observedBeforeRollback, thirdMAC)
	}

	if result.Status != OwnedLinkFailed || result.Err == nil {
		t.Fatalf("result after rollback = %+v, want OwnedLinkFailed", result)
	}

	if got := reconciler.state.Memberships[connectionID].SlaveMAC; got != secondMAC {
		t.Fatalf("in-memory SlaveMAC after rollback = %q, want %q", got, secondMAC)
	}

	if got := readDiskMAC(); got != secondMAC {
		t.Fatalf("disk SlaveMAC after rollback = %q, want %q", got, secondMAC)
	}

	// A write-ahead save error prevents applyHardwareAddress from running.
	blockingPath := filepath.Join(t.TempDir(), "not-a-dir", "owned-links.json")
	if err := os.WriteFile(filepath.Dir(blockingPath), []byte("file"), 0o600); err != nil {
		t.Fatalf("create blocking file: %v", err)
	}

	reconciler.statePath = blockingPath
	applyHardwareAddress = func(_ *netlink.Link, _ string) (bool, error) {
		t.Fatal("applyHardwareAddress should not run when write-ahead save fails")

		return false, nil
	}

	result = newOwnedLinkResult(connectionID, "slave0", OwnedLinkWaiting)
	if reconciler.reconcileLinkMAC(connectionID, &link, fourthMAC, &result) {
		t.Fatal("reconcileLinkMAC returned true when write-ahead save failed")
	}

	if got := reconciler.state.Memberships[connectionID].SlaveMAC; got != secondMAC {
		t.Fatalf("in-memory SlaveMAC after failed save = %q, want %q", got, secondMAC)
	}
}

func TestKeyToPath(t *testing.T) {
	cases := []struct {
		key  string
		want string
	}{
		{
			key:  "net.ipv6.conf.eth0.disable_ipv6",
			want: "/proc/sys/net/ipv6/conf/eth0/disable_ipv6",
		},
		{
			key:  "net.ipv6.conf.eth0.accept_ra",
			want: "/proc/sys/net/ipv6/conf/eth0/accept_ra",
		},
		{
			key:  "net.ipv4.conf.all.forwarding",
			want: "/proc/sys/net/ipv4/conf/all/forwarding",
		},
		{
			// VLAN-style NIC name.
			key:  "net.ipv6.conf.enwan0.3242.accept_ra",
			want: "/proc/sys/net/ipv6/conf/enwan0.3242/accept_ra",
		},
		{
			// VLAN-style NIC name.
			key:  "net.ipv6.conf.enwan0.3242.disable_ipv6",
			want: "/proc/sys/net/ipv6/conf/enwan0.3242/disable_ipv6",
		},
		{
			// Non-conf path: every dot becomes a slash.
			key:  "net.core.somaxconn",
			want: "/proc/sys/net/core/somaxconn",
		},
	}
	for _, tc := range cases {
		t.Run(
			tc.key,
			func(t *testing.T) {
				if got := keyToPath(tc.key); got != tc.want {
					t.Errorf("keyToPath(%q) = %q, want %q", tc.key, got, tc.want)
				}
			},
		)
	}
}
