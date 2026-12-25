package netif

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
)

func TestDHCPRenewRebindAndExpireWithdrawsLease(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				leaseLifetime = time.Hour
				renewAt       = 30 * time.Minute
				rebindAt      = 52*time.Minute + 30*time.Second
			)

			serverIP := net.IPv4(198, 51, 100, 2)
			clientIP := net.IPv4(198, 51, 100, 100)
			started := time.Now()
			var renewSeen, rebindSeen bool

			reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() == dhcpv4.MessageTypeRequest &&
					packet.ClientIPAddr.Equal(clientIP) {
					if packet.IsBroadcast() {
						rebindSeen = true
					} else {
						renewSeen = true
					}

					return
				}

				answerType := dhcpv4.MessageTypeOffer
				if packet.MessageType() == dhcpv4.MessageTypeRequest {
					answerType = dhcpv4.MessageTypeAck
				}

				answer, err := dhcpv4.NewReplyFromRequest(
					packet,
					dhcpv4.WithMessageType(answerType),
					dhcpv4.WithYourIP(clientIP),
					dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIP)),
					dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
					dhcpv4.WithOption(dhcpv4.OptRouter(serverIP)),
					dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(leaseLifetime)),
					dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(renewAt)),
					dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(rebindAt)),
				)
				if err != nil {
					t.Error(err)

					return
				}

				send(answer)
			}

			client := newDHCPTimingClient(t, time.Minute, reply)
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

			var sawRenewing, sawRebinding, sawExpired bool
			deadline := time.After(leaseLifetime + time.Minute)

			for !sawExpired {
				select {
				case event := <-client.Events:
					switch event.State {
					case LeaseRenewing:
						if time.Since(started) < renewAt {
							t.Fatalf("entered RENEWING too early at %v", time.Since(started))
						}

						sawRenewing = true
					case LeaseRebinding:
						if time.Since(started) < rebindAt {
							t.Fatalf("entered REBINDING too early at %v", time.Since(started))
						}

						sawRebinding = true
					case LeaseExpired:
						if time.Since(started) != leaseLifetime {
							t.Fatalf("EXPIRED at %v, want %v", time.Since(started), leaseLifetime)
						}

						if event.InvalidationEpoch != 1 {
							t.Fatalf("InvalidationEpoch = %d, want 1", event.InvalidationEpoch)
						}

						sawExpired = true
					}
				case <-deadline:
					t.Fatal("lease did not expire before deadline")
				}
			}

			if !sawRenewing || !sawRebinding || !renewSeen || !rebindSeen {
				t.Fatalf(
					"missing lifecycle steps: sawRenewing=%t sawRebinding=%t renewSeen=%t rebindSeen=%t",
					sawRenewing,
					sawRebinding,
					renewSeen,
					rebindSeen,
				)
			}
		},
	)
}

func TestDHCPRenewSilentThenRebindSwitchesServerAndRoutes(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				leaseLifetime = time.Hour
				renewAt       = 30 * time.Minute
				rebindAt      = 52*time.Minute + 30*time.Second
			)

			primaryServer := net.IPv4(198, 51, 100, 2)
			backupServer := net.IPv4(198, 51, 100, 3)
			clientIP := net.IPv4(198, 51, 100, 100)
			started := time.Now()
			var renewSeen bool

			reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
				server := primaryServer
				if packet.MessageType() == dhcpv4.MessageTypeRequest &&
					packet.ClientIPAddr.Equal(clientIP) {
					if !packet.IsBroadcast() {
						renewSeen = true

						return
					}

					server = backupServer
				}

				answerType := dhcpv4.MessageTypeOffer
				if packet.MessageType() == dhcpv4.MessageTypeRequest {
					answerType = dhcpv4.MessageTypeAck
				}

				defaultRoute := &dhcpv4.Route{
					Dest:   &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
					Router: server,
				}
				answer, err := dhcpv4.NewReplyFromRequest(
					packet,
					dhcpv4.WithMessageType(answerType),
					dhcpv4.WithYourIP(clientIP),
					dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)),
					dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(32, 32))),
					dhcpv4.WithOption(dhcpv4.OptClasslessStaticRoute(defaultRoute)),
					dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(leaseLifetime)),
					dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(renewAt)),
					dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(rebindAt)),
				)
				if err != nil {
					t.Error(err)

					return
				}

				send(answer)
			}

			client := newDHCPTimingClient(t, time.Minute, reply)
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

			initial := <-client.Events
			if initial.State != LeaseBound || !initial.Server.Equal(primaryServer) {
				t.Fatalf("initial lease = %+v", initial)
			}

			deadline := time.After(leaseLifetime)

			for {
				select {
				case event := <-client.Events:
					if event.State == LeaseExpired {
						t.Fatalf("lease expired before rebinding completed: %+v", event)
					}

					if event.State == LeaseBound && event.Server.Equal(backupServer) {
						if !renewSeen {
							t.Fatal("client rebound without first attempting unicast renewal")
						}

						if !event.Gateway.Equal(backupServer) || event.PrefixLen != 32 {
							t.Fatalf("rebound lease route or mask mismatch: %+v", event)
						}

						if elapsed := time.Since(started); elapsed >= leaseLifetime {
							t.Fatalf("rebind completed after expiry at %v", elapsed)
						}

						return
					}
				case <-deadline:
					t.Fatal("client did not rebind to backup server before expiry")
				}
			}
		},
	)
}

func TestDHCPRebindNAKWithdrawsAndReacquiresReplacement(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				leaseLifetime = time.Hour
				renewAt       = 30 * time.Minute
				rebindAt      = 52*time.Minute + 30*time.Second
			)

			primaryServer := net.IPv4(198, 51, 100, 2)
			backupServer := net.IPv4(198, 51, 100, 3)
			originalIP := net.IPv4(198, 51, 100, 100)
			replacementIP := net.IPv4(198, 51, 100, 101)
			started := time.Now()
			var nakSent bool

			reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() == dhcpv4.MessageTypeRequest &&
					packet.ClientIPAddr.Equal(originalIP) {
					if !packet.IsBroadcast() {
						return
					}

					nakSent = true
					nak, err := dhcpv4.NewReplyFromRequest(
						packet,
						dhcpv4.WithMessageType(dhcpv4.MessageTypeNak),
						dhcpv4.WithOption(dhcpv4.OptServerIdentifier(backupServer)),
					)
					if err != nil {
						t.Error(err)

						return
					}

					send(nak)

					return
				}

				assigned := originalIP
				server := primaryServer
				if nakSent {
					assigned = replacementIP
					server = backupServer
				}

				answerType := dhcpv4.MessageTypeOffer
				if packet.MessageType() == dhcpv4.MessageTypeRequest {
					answerType = dhcpv4.MessageTypeAck
				}

				answer, err := dhcpv4.NewReplyFromRequest(
					packet,
					dhcpv4.WithMessageType(answerType),
					dhcpv4.WithYourIP(assigned),
					dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)),
					dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
					dhcpv4.WithOption(dhcpv4.OptRouter(server)),
					dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(leaseLifetime)),
					dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(renewAt)),
					dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(rebindAt)),
				)
				if err != nil {
					t.Error(err)

					return
				}

				send(answer)
			}

			client := newDHCPTimingClient(t, time.Minute, reply)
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

			var sawExpiredBeforeExpiry bool
			deadline := time.After(leaseLifetime)

			for {
				select {
				case event := <-client.Events:
					if event.State == LeaseExpired {
						if time.Since(started) >= leaseLifetime {
							t.Fatalf(
								"NAK withdrew lease only after expiry at %v",
								time.Since(started),
							)
						}

						sawExpiredBeforeExpiry = true
					}

					if event.State == LeaseBound && event.IP.Equal(replacementIP) {
						if !sawExpiredBeforeExpiry {
							t.Fatal("replacement bound without first withdrawing the NAKed lease")
						}

						if event.InvalidationEpoch != 1 {
							t.Fatalf("InvalidationEpoch = %d, want 1", event.InvalidationEpoch)
						}

						return
					}
				case <-deadline:
					t.Fatal("client did not acquire replacement lease after NAK")
				}
			}
		},
	)
}

func TestDHCPReconnectDuringRenewalVerifiesAndRebindsOriginal(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				leaseLifetime = time.Hour
				renewAt       = 30 * time.Minute
				rebindAt      = 50 * time.Minute
			)

			serverIP := net.IPv4(198, 51, 100, 2)
			clientIP := net.IPv4(198, 51, 100, 101)
			silent := false
			var verifySeen bool

			reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() == dhcpv4.MessageTypeRequest &&
					packet.ClientIPAddr.IsUnspecified() &&
					packet.RequestedIPAddress().Equal(clientIP) &&
					!packet.Options.Has(dhcpv4.OptionServerIdentifier) &&
					packet.IsBroadcast() {
					verifySeen = true
				}

				if silent {
					return
				}

				answerType := dhcpv4.MessageTypeOffer
				if packet.MessageType() == dhcpv4.MessageTypeRequest {
					answerType = dhcpv4.MessageTypeAck
				}

				answer, err := dhcpv4.NewReplyFromRequest(
					packet,
					dhcpv4.WithMessageType(answerType),
					dhcpv4.WithYourIP(clientIP),
					dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIP)),
					dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
					dhcpv4.WithOption(dhcpv4.OptRouter(serverIP)),
					dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(leaseLifetime)),
					dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(renewAt)),
					dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(rebindAt)),
				)
				if err != nil {
					t.Error(err)

					return
				}

				send(answer)
			}

			client := newDHCPTimingClient(t, 2*time.Hour, reply)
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

			initial := <-client.Events
			if initial.State != LeaseBound || !initial.IP.Equal(clientIP) {
				t.Fatalf("initial lease = %+v", initial)
			}

			silent = true
			deadline := time.After(rebindAt)

			for {
				select {
				case event := <-client.Events:
					if event.State == LeaseRenewing {
						client.VerifyLease()
						silent = false

						continue
					}

					if event.State == LeaseBound && verifySeen && event.IP.Equal(clientIP) {
						if event.InvalidationEpoch != 0 {
							t.Fatalf("InvalidationEpoch = %d, want 0", event.InvalidationEpoch)
						}

						return
					}

					if event.State == LeaseExpired {
						t.Fatalf("lease expired unexpectedly: %+v", event)
					}
				case <-deadline:
					t.Fatalf(
						"client did not verify and rebind original lease; verifySeen=%t",
						verifySeen,
					)
				}
			}
		},
	)
}

func TestDHCPRecoveryDiscoverNewAddressReplacesSavedLease(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			testDHCPRecoveryDiscover(t, net.IPv4(198, 51, 100, 77), net.IPv4(198, 51, 100, 3))
		},
	)
}

func TestDHCPRecoveryDiscoverSameAddressKeepsAndRebindsLease(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			testDHCPRecoveryDiscover(t, net.IPv4(198, 51, 100, 100), net.IPv4(198, 51, 100, 3))
		},
	)
}

func testDHCPRecoveryDiscover(t *testing.T, offeredIP, offeredGateway net.IP) {
	t.Helper()
	const (
		restartWindow = 5 * time.Second
		leaseLifetime = 10 * time.Minute
	)

	savedIP := net.IPv4(198, 51, 100, 100)
	savedServer := net.IPv4(198, 51, 100, 2)
	started := time.Now()
	serverUp := false
	var discoverSeen bool

	reply := func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
		if !serverUp {
			return
		}

		if packet.MessageType() == dhcpv4.MessageTypeDiscover {
			discoverSeen = true
		}

		answerType := dhcpv4.MessageTypeOffer
		if packet.MessageType() == dhcpv4.MessageTypeRequest {
			if !packet.Options.Has(dhcpv4.OptionServerIdentifier) {
				return
			}

			answerType = dhcpv4.MessageTypeAck
		}

		answer, err := dhcpv4.NewReplyFromRequest(
			packet,
			dhcpv4.WithMessageType(answerType),
			dhcpv4.WithYourIP(offeredIP),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(savedServer)),
			dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
			dhcpv4.WithOption(dhcpv4.OptRouter(offeredGateway)),
			dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(leaseLifetime)),
		)
		if err != nil {
			t.Error(err)

			return
		}

		send(answer)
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
		RenewAt:          started.Add(leaseLifetime / 2),
		RebindAt:         started.Add(leaseLifetime * 7 / 8),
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

	time.AfterFunc(restartWindow/2, func() { serverUp = true })

	var sawExpired bool
	deadline := time.After(leaseLifetime)

	for {
		select {
		case event := <-client.Events:
			if event.State == LeaseExpired {
				sawExpired = true

				continue
			}

			if event.State == LeaseBound {
				if event.IP.Equal(savedIP) && !event.Gateway.Equal(offeredGateway) {
					continue
				}

				if !discoverSeen {
					t.Fatal("client rebound without sending recovery DISCOVER")
				}

				if !event.IP.Equal(offeredIP) || !event.Gateway.Equal(offeredGateway) {
					t.Fatalf(
						"recovered lease = %+v, want ip=%s gw=%s",
						event,
						offeredIP,
						offeredGateway,
					)
				}

				if !offeredIP.Equal(savedIP) && !sawExpired {
					t.Fatal("client replaced saved IP without emitting LeaseExpired")
				}

				if offeredIP.Equal(savedIP) && sawExpired {
					t.Fatal("client emitted LeaseExpired when recovering the same IP")
				}

				return
			}
		case <-deadline:
			t.Fatal("client did not recover lease via DISCOVER before deadline")
		}
	}
}

func TestDHCPRecoveryDiscoverInterfaceReplacementExpiresSavedLease(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				restartWindow = 5 * time.Second
				leaseLifetime = 10 * time.Minute
			)

			savedIP := net.IPv4(198, 51, 100, 100)
			savedServer := net.IPv4(198, 51, 100, 2)
			started := time.Now()
			currentLink := &net.Interface{
				Name:         "wan0",
				Index:        3,
				HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
				Flags:        net.FlagUp | net.FlagRunning,
			}
			replaced := false

			reply := func(packet *dhcpv4.DHCPv4, _ func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() == dhcpv4.MessageTypeDiscover && !replaced {
					replaced = true
					currentLink = &net.Interface{
						Name:         "wan0",
						Index:        9,
						HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9},
						Flags:        net.FlagUp | net.FlagRunning,
					}
				}
			}

			client := newDHCPTimingClient(t, restartWindow, reply)
			client.lookupLink = func(string) (*net.Interface, error) { return currentLink, nil }
			client.cfg.CachedLease = &LeaseInfo{
				State:            LeaseBound,
				LinkIndex:        3,
				LinkHardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
				IP:               savedIP,
				PrefixLen:        24,
				Gateway:          savedServer,
				Server:           savedServer,
				LeaseTime:        leaseLifetime,
				AcquiredAt:       started,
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

			deadline := time.After(time.Minute)

			for {
				select {
				case event := <-client.Events:
					if event.State == LeaseExpired {
						if !replaced {
							t.Fatal("saved lease expired before interface replacement occurred")
						}

						if event.InvalidationEpoch != 1 {
							t.Fatalf("InvalidationEpoch = %d, want 1", event.InvalidationEpoch)
						}

						return
					}
				case <-deadline:
					t.Fatal("replaced interface did not expire the saved lease")
				}
			}
		},
	)
}

func TestDHCPRecoveryDiscoverLinkChangeSendsNewMAC(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			const (
				restartWindow = 5 * time.Second
				leaseLifetime = 10 * time.Minute
			)

			savedIP := net.IPv4(198, 51, 100, 100)
			savedServer := net.IPv4(198, 51, 100, 2)
			newMAC := net.HardwareAddr{2, 0, 0, 0, 0, 8}
			started := time.Now()
			currentLink := &net.Interface{
				Name:         "wan0",
				Index:        3,
				HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
				Flags:        net.FlagUp | net.FlagRunning,
			}
			replaced := false
			var sawNewMAC bool

			reply := func(packet *dhcpv4.DHCPv4, _ func(*dhcpv4.DHCPv4)) {
				if packet.MessageType() != dhcpv4.MessageTypeDiscover {
					return
				}

				if !replaced {
					replaced = true
					currentLink = &net.Interface{
						Name:         "wan0",
						Index:        8,
						HardwareAddr: newMAC,
						Flags:        net.FlagUp | net.FlagRunning,
					}

					return
				}

				if packet.ClientHWAddr.String() == newMAC.String() {
					sawNewMAC = true
				}
			}

			client := newDHCPTimingClient(t, restartWindow, reply)
			client.lookupLink = func(string) (*net.Interface, error) { return currentLink, nil }
			client.openClient = func(_ *LeaseInfo, options ...nclient4.ClientOpt) (
				*nclient4.Client,
				error,
			) {
				wire, peer := net.Pipe()
				t.Cleanup(func() { _ = peer.Close() })
				conn := renewalPacketConn{
					Conn: wire,
					sent: func(packet *dhcpv4.DHCPv4) { reply(packet, nil) },
				}

				return nclient4.NewWithConn(conn, currentLink.HardwareAddr, options...)
			}
			client.cfg.CachedLease = &LeaseInfo{
				State:            LeaseBound,
				LinkIndex:        3,
				LinkHardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
				IP:               savedIP,
				PrefixLen:        24,
				Gateway:          savedServer,
				Server:           savedServer,
				LeaseTime:        leaseLifetime,
				AcquiredAt:       started,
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

			deadline := time.After(time.Minute)

			for !sawNewMAC {
				select {
				case <-client.Events:
				case <-time.After(100 * time.Millisecond):
				case <-deadline:
					t.Fatal("replacement link did not send DISCOVER with the new MAC address")
				}
			}
		},
	)
}
