package netif

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/mdlayher/ndp"
)

func TestLeaseStoreSaveModeAndNoTempArtifacts(t *testing.T) {
	t.Parallel()

	directory := filepath.Join(t.TempDir(), "leases")
	path := filepath.Join(directory, "wan-isp1-dhcpv4.json")
	store := NewLeaseStore(path)
	record := LeaseRecord{
		ConnectionID:     "wan-isp1",
		Protocol:         LeaseProtocolDHCPv4,
		InterfaceName:    "wan0",
		LinkHardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
		ProtocolIdentity: []byte{1, 2, 3},
		Clock: LeaseClockSnapshot{
			WallTime: time.Now().UTC(),
			BootID:   "boot-1",
			Uptime:   time.Minute,
		},
		Payload: json.RawMessage(`{"ip":"198.51.100.10"}`),
	}

	if err := store.Save(record); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("lease file mode = %o, want 600", info.Mode().Perm())
	}

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}

	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("unexpected files in lease directory: %v", entries)
	}

	loaded, err := store.Load("wan-isp1", LeaseProtocolDHCPv4)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if loaded.ConnectionID != record.ConnectionID || loaded.InterfaceName != record.InterfaceName {
		t.Fatalf("loaded record mismatch: %+v", loaded)
	}
}

func TestDHCPRecoveryRetainsUnexpiredLeaseWhenServerSilent(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				restartWindow = 2 * time.Second
				leaseLifetime = 2 * time.Minute
			)

			savedIP := net.IPv4(198, 51, 100, 50)
			savedServer := net.IPv4(198, 51, 100, 2)
			started := time.Now()
			var sawRenewOrRebind bool

			reply := func(packet *dhcpv4.DHCPv4, _ func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() == dhcpv4.MessageTypeRequest &&
					packet.ClientIPAddr.Equal(savedIP) {
					sawRenewOrRebind = true
				}
			}

			client := newDHCPTimingClient(t, restartWindow, reply)
			client.cfg.CachedLease = &LeaseInfo{
				State:            LeaseBound,
				LinkIndex:        client.origin.LinkIndex,
				LinkHardwareAddr: append(net.HardwareAddr(nil), client.origin.LinkHardwareAddr...),
				IP:               savedIP,
				PrefixLen:        24,
				Gateway:          savedServer,
				Server:           savedServer,
				LeaseTime:        leaseLifetime,
				AcquiredAt:       started,
				RenewAt:          started.Add(time.Minute),
				RebindAt:         started.Add(105 * time.Second),
				ExpiresAt:        started.Add(leaseLifetime),
			}

			ctx, cancel := context.WithCancel(t.Context())
			runDone := make(chan struct{})
			defer func() {
				cancel()
				<-runDone
			}()
			go func() {
				defer close(runDone)
				client.run(ctx)
			}()

			var sawBound, sawExpired bool
			deadline := time.After(leaseLifetime + 5*time.Second)

			for !sawExpired {
				select {
				case event := <-client.Events:
					switch event.State {
					case LeaseBound:
						if !event.IP.Equal(savedIP) {
							t.Fatalf("retained lease IP = %v, want %v", event.IP, savedIP)
						}

						if time.Since(started) >= time.Minute {
							t.Fatalf("retained lease bound too late at %v", time.Since(started))
						}

						sawBound = true
					case LeaseExpired:
						if !sawBound {
							t.Fatal("lease expired without first publishing unexpired saved lease")
						}

						if time.Since(started) < leaseLifetime {
							t.Fatalf(
								"lease expired early at %v, want %v",
								time.Since(started),
								leaseLifetime,
							)
						}

						sawExpired = true
					}
				case <-deadline:
					t.Fatal("timed out waiting for retained lease lifecycle")
				}
			}

			if !sawRenewOrRebind {
				t.Fatal("client did not enter renewal/rebind loop for retained saved lease")
			}
		},
	)
}

func TestDHCPRecoveryDiscardsSavedLeaseOnNAK(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			savedIP := net.IPv4(198, 51, 100, 50)
			newIP := net.IPv4(198, 51, 100, 99)
			serverIP := net.IPv4(198, 51, 100, 2)
			started := time.Now()
			var sawDiscover bool

			reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() == dhcpv4.MessageTypeRequest &&
					!packet.Options.Has(dhcpv4.OptionServerIdentifier) &&
					packet.RequestedIPAddress().Equal(savedIP) {
					nak, err := dhcpv4.NewReplyFromRequest(
						packet,
						dhcpv4.WithMessageType(dhcpv4.MessageTypeNak),
						dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIP)),
					)
					if err != nil {
						t.Error(err)

						return
					}

					send(nak)

					return
				}

				if packet.MessageType() == dhcpv4.MessageTypeDiscover {
					sawDiscover = true
				}

				answerType := dhcpv4.MessageTypeOffer
				if packet.MessageType() == dhcpv4.MessageTypeRequest {
					answerType = dhcpv4.MessageTypeAck
				}

				answer, err := dhcpv4.NewReplyFromRequest(
					packet,
					dhcpv4.WithMessageType(answerType),
					dhcpv4.WithYourIP(newIP),
					dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIP)),
					dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
					dhcpv4.WithOption(dhcpv4.OptRouter(serverIP)),
					dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Hour)),
				)
				if err != nil {
					t.Error(err)

					return
				}

				send(answer)
			}

			client := newDHCPTimingClient(t, time.Minute, reply)
			client.cfg.CachedLease = &LeaseInfo{
				State:            LeaseBound,
				LinkIndex:        client.origin.LinkIndex,
				LinkHardwareAddr: append(net.HardwareAddr(nil), client.origin.LinkHardwareAddr...),
				IP:               savedIP,
				PrefixLen:        24,
				Gateway:          serverIP,
				Server:           serverIP,
				LeaseTime:        time.Hour,
				AcquiredAt:       started,
				ExpiresAt:        started.Add(time.Hour),
			}

			ctx, cancel := context.WithCancel(t.Context())
			runDone := make(chan struct{})
			defer func() {
				cancel()
				<-runDone
			}()
			go func() {
				defer close(runDone)
				client.run(ctx)
			}()

			var sawExpired bool
			deadline := time.After(5 * time.Second)

			for {
				select {
				case event := <-client.Events:
					if event.State == LeaseExpired {
						sawExpired = true
					}

					if event.State == LeaseBound && event.IP.Equal(newIP) {
						if !sawExpired || !sawDiscover {
							t.Fatalf(
								"expected LeaseExpired and DISCOVER after NAK: expired=%t discover=%t",
								sawExpired,
								sawDiscover,
							)
						}

						return
					}
				case <-deadline:
					t.Fatal("timed out waiting for replacement lease after NAK")
				}
			}
		},
	)
}

func TestDHCPv4RFC2131BackoffDefaultsAndJitter(t *testing.T) {
	t.Parallel()

	cfg := normalizeDHCPConfig(DHCPConfig{Iface: "wan0"})
	if cfg.InitialBackoff != 4*time.Second {
		t.Fatalf("default InitialBackoff = %v, want 4s", cfg.InitialBackoff)
	}

	if cfg.MaxBackoff != 64*time.Second {
		t.Fatalf("default MaxBackoff = %v, want 64s", cfg.MaxBackoff)
	}

	wantSchedule := []time.Duration{
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		64 * time.Second,
		64 * time.Second,
	}
	current := cfg.InitialBackoff

	for i, want := range wantSchedule {
		if current != want {
			t.Fatalf("step %d backoff = %v, want %v", i, current, want)
		}

		current = nextBackoff(current, cfg.MaxBackoff)
	}

	client := &DHCPClient{backoffJitter: randomDHCPJitter}
	seen := make(map[time.Duration]bool)

	for range 32 {
		wait := client.backoffWait(4 * time.Second)
		if wait < 3*time.Second || wait > 5*time.Second {
			t.Fatalf("jittered 4s backoff = %v, want within [3s, 5s]", wait)
		}

		seen[wait] = true
	}

	if len(seen) < 2 {
		t.Fatalf("expected random jitter across samples, got %d distinct values", len(seen))
	}
}

type fakeRASolicitor struct {
	timeouts []time.Duration
	replyAt  int
	reply    *ndp.RouterAdvertisement
}

func (fake *fakeRASolicitor) SolicitRA(
	ctx context.Context,
	timeout time.Duration,
) (*ndp.RouterAdvertisement, error) {
	fake.timeouts = append(fake.timeouts, timeout)
	if fake.replyAt > 0 && len(fake.timeouts) == fake.replyAt {
		return fake.reply, nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, context.DeadlineExceeded
	}
}

func (*fakeRASolicitor) Close() error { return nil }

func TestWaitDHCPv6RABoundedIntervals(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			link := &net.Interface{Name: "wan0", Index: 7}
			solicitor := &fakeRASolicitor{
				replyAt: 15,
				reply:   &ndp.RouterAdvertisement{ManagedConfiguration: true},
			}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))

			ok := waitDHCPv6RAWithSolicitor(
				t.Context(),
				log,
				link.Name,
				link.Index,
				true,
				solicitor,
				func(string) (*net.Interface, error) { return link, nil },
			)
			if !ok {
				t.Fatal("waitDHCPv6RAWithSolicitor returned false, want true")
			}

			if len(solicitor.timeouts) != 15 {
				t.Fatalf("solicitation count = %d, want 15", len(solicitor.timeouts))
			}

			for i := range ndpMaxRSInitialCount {
				if solicitor.timeouts[i] != ndpInitialRSInterval {
					t.Fatalf(
						"initial RS %d timeout = %v, want %v",
						i,
						solicitor.timeouts[i],
						ndpInitialRSInterval,
					)
				}
			}

			if solicitor.timeouts[3] <= ndpInitialRSInterval {
				t.Fatalf(
					"RS 4 did not back off past %v: got %v",
					ndpInitialRSInterval,
					solicitor.timeouts[3],
				)
			}

			maxAllowed := ndpMaxRSInterval + ndpMaxRSInterval/dhcpv6JitterDivisor

			for i, timeout := range solicitor.timeouts {
				if timeout > maxAllowed {
					t.Fatalf("RS %d timeout %v exceeded RFC 7559 max %v", i, timeout, maxAllowed)
				}
			}
		},
	)
}

func makeDHCPv6TestResponse(
	messageType dhcpv6.MessageType,
	xid dhcpv6.TransactionID,
	clientDUID []byte,
	serverDUID []byte,
	iaid uint32,
	prefix netip.Prefix,
	pref *uint8,
) *dhcpv6.Message {
	clientID, _ := dhcpv6.DUIDFromBytes(clientDUID)
	serverID, _ := dhcpv6.DUIDFromBytes(serverDUID)
	response := &dhcpv6.Message{
		MessageType:   messageType,
		TransactionID: xid,
	}
	dhcpv6.WithClientID(clientID)(response)
	dhcpv6.WithServerID(serverID)(response)
	if pref != nil {
		response.AddOption(dhcpv6.OptPreference(*pref))
	}

	if prefix.IsValid() {
		var encodedIAID [4]byte
		binary.BigEndian.PutUint32(encodedIAID[:], iaid)
		association := &dhcpv6.OptIAPD{
			IaId: encodedIAID,
			T1:   30 * time.Second,
			T2:   60 * time.Second,
		}
		association.Options.Add(&dhcpv6.OptIAPrefix{
			Prefix:            prefixToIPNet(prefix),
			PreferredLifetime: 90 * time.Second,
			ValidLifetime:     120 * time.Second,
		})
		response.AddOption(association)
	}

	return response
}

func TestDHCPv6AcquireSelectsHighestPreferenceAdvertise(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			link := &net.Interface{
				Name:         "wan0",
				Index:        2,
				HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7},
			}
			duid := []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 7}
			lowServer := []byte{0, 3, 0, 1, 0, 0, 0, 0, 0, 1}
			highServer := []byte{0, 3, 0, 1, 0, 0, 0, 0, 0, 2}
			lowPrefix := netip.MustParsePrefix("2001:db8:10::/56")
			highPrefix := netip.MustParsePrefix("2001:db8:20::/56")

			config := DHCPv6PDConfig{
				Iface:         link.Name,
				DUID:          duid,
				IAID:          19,
				RequestPrefix: true,
			}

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

			solicitMaxRT := time.Hour
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			type result struct {
				lease DHCPv6PDLease
				err   error
			}
			done := make(chan result, 1)
			go func() {
				lease, acquireErr := acquireDHCPv6(
					t.Context(),
					log,
					transport,
					config,
					link,
					&solicitMaxRT,
					nil,
					time.Time{},
					0,
					nil,
				)
				done <- result{lease: lease, err: acquireErr}
			}()

			solicit := readDHCPv6TestMessage(t, server)
			if solicit.MessageType != dhcpv6.MessageTypeSolicit {
				t.Fatalf("first message = %s, want SOLICIT", solicit.MessageType)
			}

			lowPref := uint8(10)
			highPref := uint8(80)
			advLow := makeDHCPv6TestResponse(
				dhcpv6.MessageTypeAdvertise,
				solicit.TransactionID,
				duid,
				lowServer,
				config.IAID,
				lowPrefix,
				&lowPref,
			)
			advHigh := makeDHCPv6TestResponse(
				dhcpv6.MessageTypeAdvertise,
				solicit.TransactionID,
				duid,
				highServer,
				config.IAID,
				highPrefix,
				&highPref,
			)
			if _, err := server.Write(advLow.ToBytes()); err != nil {
				t.Fatal(err)
			}

			if _, err := server.Write(advHigh.ToBytes()); err != nil {
				t.Fatal(err)
			}

			request := readDHCPv6TestMessage(t, server)
			if request.MessageType != dhcpv6.MessageTypeRequest {
				t.Fatalf("second message = %s, want REQUEST", request.MessageType)
			}

			if !bytes.Equal(request.Options.ServerID().ToBytes(), highServer) {
				t.Fatalf(
					"REQUEST sent to low-preference server %x, want %x",
					request.Options.ServerID().ToBytes(),
					highServer,
				)
			}

			reply := makeDHCPv6TestResponse(
				dhcpv6.MessageTypeReply,
				request.TransactionID,
				duid,
				highServer,
				config.IAID,
				highPrefix,
				nil,
			)
			if _, err := server.Write(reply.ToBytes()); err != nil {
				t.Fatal(err)
			}

			got := <-done
			if got.err != nil {
				t.Fatalf("acquireDHCPv6: %v", got.err)
			}

			if len(got.lease.Prefixes) != 1 || got.lease.Prefixes[0].Prefix != highPrefix {
				t.Fatalf("acquired prefixes = %+v, want %s", got.lease.Prefixes, highPrefix)
			}
		},
	)
}

func TestDHCPv6AcquirePreference255WinsImmediately(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			link := &net.Interface{
				Name:         "wan0",
				Index:        2,
				HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7},
			}
			duid := []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 7}
			serverDUID := []byte{0, 3, 0, 1, 0, 0, 0, 0, 0, 9}
			prefix := netip.MustParsePrefix("2001:db8:255::/56")

			config := DHCPv6PDConfig{
				Iface:         link.Name,
				DUID:          duid,
				IAID:          19,
				RequestPrefix: true,
			}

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

			solicitMaxRT := time.Hour
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			done := make(chan error, 1)
			go func() {
				_, acquireErr := acquireDHCPv6(
					t.Context(),
					log,
					transport,
					config,
					link,
					&solicitMaxRT,
					nil,
					time.Time{},
					0,
					nil,
				)
				done <- acquireErr
			}()

			solicit := readDHCPv6TestMessage(t, server)
			sentAdvAt := time.Now()
			maxPref := uint8(255)
			adv := makeDHCPv6TestResponse(
				dhcpv6.MessageTypeAdvertise,
				solicit.TransactionID,
				duid,
				serverDUID,
				config.IAID,
				prefix,
				&maxPref,
			)
			if _, err := server.Write(adv.ToBytes()); err != nil {
				t.Fatal(err)
			}

			request := readDHCPv6TestMessage(t, server)
			if request.MessageType != dhcpv6.MessageTypeRequest {
				t.Fatalf("second message = %s, want REQUEST", request.MessageType)
			}

			if elapsed := time.Since(sentAdvAt); elapsed >= time.Second {
				t.Fatalf("preference 255 waited %v before sending REQUEST", elapsed)
			}

			reply := makeDHCPv6TestResponse(
				dhcpv6.MessageTypeReply,
				request.TransactionID,
				duid,
				serverDUID,
				config.IAID,
				prefix,
				nil,
			)
			if _, err := server.Write(reply.ToBytes()); err != nil {
				t.Fatal(err)
			}

			if err := <-done; err != nil {
				t.Fatalf("acquireDHCPv6: %v", err)
			}
		},
	)
}

func TestDHCPv6ParsePreservesOmittedUnexpiredPrefix(t *testing.T) {
	t.Parallel()

	now := time.Now()
	link := &net.Interface{
		Name:         "wan0",
		Index:        2,
		HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7},
	}
	duid := []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 7}
	serverDUID := []byte{0, 3, 0, 1, 0, 0, 0, 0, 0, 3}
	updatedPrefix := netip.MustParsePrefix("2001:db8:1::/56")
	withdrawnPrefix := netip.MustParsePrefix("2001:db8:2::/56")
	omittedPrefix := netip.MustParsePrefix("2001:db8:3::/56")

	previous := &DHCPv6PDLease{
		LinkName:      link.Name,
		LinkIndex:     link.Index,
		DUID:          duid,
		IAID:          19,
		ServerID:      serverDUID,
		RequestPrefix: true,
		Prefixes: []DelegatedPrefix{
			{
				Prefix:         updatedPrefix,
				PreferredUntil: now.Add(10 * time.Minute),
				ValidUntil:     now.Add(20 * time.Minute),
			},
			{
				Prefix:         withdrawnPrefix,
				PreferredUntil: now.Add(10 * time.Minute),
				ValidUntil:     now.Add(20 * time.Minute),
			},
			{
				Prefix:         omittedPrefix,
				PreferredUntil: now.Add(15 * time.Minute),
				ValidUntil:     now.Add(30 * time.Minute),
			},
		},
	}

	clientID, _ := dhcpv6.DUIDFromBytes(duid)
	serverID, _ := dhcpv6.DUIDFromBytes(serverDUID)
	reply := &dhcpv6.Message{MessageType: dhcpv6.MessageTypeReply}
	dhcpv6.WithClientID(clientID)(reply)
	dhcpv6.WithServerID(serverID)(reply)
	var encodedIAID [4]byte
	binary.BigEndian.PutUint32(encodedIAID[:], 19)
	iapd := &dhcpv6.OptIAPD{IaId: encodedIAID, T1: 30 * time.Minute, T2: 50 * time.Minute}
	iapd.Options.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefixToIPNet(updatedPrefix),
		PreferredLifetime: time.Hour,
		ValidLifetime:     2 * time.Hour,
	})
	iapd.Options.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefixToIPNet(withdrawnPrefix),
		PreferredLifetime: 0,
		ValidLifetime:     0,
	})
	reply.AddOption(iapd)

	config := DHCPv6PDConfig{
		Iface:         link.Name,
		DUID:          duid,
		IAID:          19,
		RequestPrefix: true,
	}
	parsed, err := parseDHCPv6(reply, config, serverDUID, link, previous)
	if err != nil {
		t.Fatalf("parseDHCPv6: %v", err)
	}

	if len(parsed.Prefixes) != 2 {
		t.Fatalf("prefixes count = %d (%+v), want 2", len(parsed.Prefixes), parsed.Prefixes)
	}

	foundUpdated := false
	foundOmitted := false

	for _, prefix := range parsed.Prefixes {
		if prefix.Prefix == withdrawnPrefix {
			t.Fatalf("withdrawn prefix %s was not removed", withdrawnPrefix)
		}

		if prefix.Prefix == updatedPrefix {
			foundUpdated = true
		}

		if prefix.Prefix == omittedPrefix {
			foundOmitted = true
			if !prefix.ValidUntil.Equal(previous.Prefixes[2].ValidUntil) {
				t.Fatalf(
					"omitted prefix valid lifetime changed: got %v, want %v",
					prefix.ValidUntil,
					previous.Prefixes[2].ValidUntil,
				)
			}
		}
	}

	if !foundUpdated || !foundOmitted {
		t.Fatalf("missing expected prefixes: updated=%t omitted=%t", foundUpdated, foundOmitted)
	}
}

func TestDHCPv6RenewNoBindingTriggersRequest(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			link := &net.Interface{
				Name:         "wan0",
				Index:        2,
				HardwareAddr: net.HardwareAddr{2, 3, 4, 5, 6, 7},
			}
			duid := []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 7}
			serverDUID := []byte{0, 3, 0, 1, 0, 0, 0, 0, 0, 4}
			oldPrefix := netip.MustParsePrefix("2001:db8:40::/56")
			newPrefix := netip.MustParsePrefix("2001:db8:41::/56")

			now := time.Now()
			config := DHCPv6PDConfig{
				Iface:         link.Name,
				DUID:          duid,
				IAID:          19,
				RequestPrefix: true,
			}
			lease := DHCPv6PDLease{
				LinkName:         link.Name,
				LinkIndex:        link.Index,
				LinkHardwareAddr: bytes.Clone(link.HardwareAddr),
				DUID:             bytes.Clone(duid),
				IAID:             config.IAID,
				ServerID:         bytes.Clone(serverDUID),
				AcquiredAt:       now.Add(-time.Minute),
				RenewAt:          now.Add(time.Second),
				RebindAt:         now.Add(30 * time.Second),
				RequestPrefix:    true,
				Prefixes: []DelegatedPrefix{
					{
						Prefix:         oldPrefix,
						PreferredUntil: now.Add(40 * time.Second),
						ValidUntil:     now.Add(60 * time.Second),
					},
				},
			}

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

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			client := &DHCPv6PDClient{
				lease:  lease,
				wake:   newDHCPv6WakeSource(testDHCPv6RAListener(nil)),
				Events: make(chan struct{}, 1),
			}
			go client.negotiate(ctx, log, transport, config, link, lease, time.Hour)

			renew := readDHCPv6TestMessage(t, server)
			if renew.MessageType != dhcpv6.MessageTypeRenew {
				t.Fatalf("first message = %s, want RENEW", renew.MessageType)
			}

			clientID, _ := dhcpv6.DUIDFromBytes(duid)
			serverID, _ := dhcpv6.DUIDFromBytes(serverDUID)
			noBindingReply := &dhcpv6.Message{
				MessageType:   dhcpv6.MessageTypeReply,
				TransactionID: renew.TransactionID,
			}
			dhcpv6.WithClientID(clientID)(noBindingReply)
			dhcpv6.WithServerID(serverID)(noBindingReply)
			var encodedIAID [4]byte
			binary.BigEndian.PutUint32(encodedIAID[:], config.IAID)
			iapd := &dhcpv6.OptIAPD{IaId: encodedIAID}
			iapd.Options.Add(&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoBinding})
			noBindingReply.AddOption(iapd)
			if _, err := server.Write(noBindingReply.ToBytes()); err != nil {
				t.Fatal(err)
			}

			request := readDHCPv6TestMessage(t, server)
			if request.MessageType != dhcpv6.MessageTypeRequest {
				t.Fatalf(
					"message after NoBinding = %s, want REQUEST (not SOLICIT)",
					request.MessageType,
				)
			}

			if !bytes.Equal(request.Options.ServerID().ToBytes(), serverDUID) {
				t.Fatalf(
					"REQUEST server ID = %x, want %x",
					request.Options.ServerID().ToBytes(),
					serverDUID,
				)
			}

			reply := makeDHCPv6TestResponse(
				dhcpv6.MessageTypeReply,
				request.TransactionID,
				duid,
				serverDUID,
				config.IAID,
				newPrefix,
				nil,
			)
			if _, err := server.Write(reply.ToBytes()); err != nil {
				t.Fatal(err)
			}

			select {
			case <-client.Events:
			case <-time.After(5 * time.Second):
				t.Fatal("client did not publish lease after Request")
			}

			got := client.LastLease()
			if len(got.Prefixes) != 1 || got.Prefixes[0].Prefix != newPrefix {
				t.Fatalf(
					"lease prefixes after NoBinding Request = %+v, want %s",
					got.Prefixes,
					newPrefix,
				)
			}

			cancel()
		},
	)
}
