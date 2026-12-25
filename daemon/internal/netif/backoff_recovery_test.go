package netif

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/vishvananda/netlink"
)

func TestDHCPRestartClientWithServer(t *testing.T) {
	if !dhcpRestartNamespace(t) {
		return
	}

	const clientInterface = "dhcrs-client"
	const serverInterface = "dhcrs-server"
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: clientInterface},
		PeerName:  serverInterface,
	}); err != nil {
		t.Skipf("veth creation unavailable: %v", err)
	}

	t.Cleanup(func() {
		link, err := netlink.LinkByName(clientInterface)
		if err == nil {
			_ = netlink.LinkDel(link)
		}
	})

	for _, name := range []string{clientInterface, serverInterface} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}

		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}

	serverLink, err := netlink.LinkByName(serverInterface)
	if err != nil {
		t.Fatal(err)
	}

	serverAddress, err := netlink.ParseAddr("192.0.2.1/24")
	if err != nil {
		t.Fatal(err)
	}

	if err := netlink.AddrAdd(serverLink, serverAddress); err != nil {
		t.Fatal(err)
	}

	clientLink, err := net.InterfaceByName(clientInterface)
	if err != nil {
		t.Fatal(err)
	}

	address := net.IPv4(192, 0, 2, 8)
	clientID := []byte{0xff, 1, 2, 3}

	for _, responseType := range []dhcpv4.MessageType{
		dhcpv4.MessageTypeAck,
		dhcpv4.MessageTypeNak,
		0,
	} {
		t.Run(
			responseType.String(),
			func(t *testing.T) {
				logs := &dhcpRestartLog{}
				caseClientID := append(append([]byte(nil), clientID...), byte(responseType))
				requests := make(chan *dhcpv4.DHCPv4, 16)
				server, err := server4.NewServer(
					serverInterface,
					&net.UDPAddr{IP: net.IPv4zero, Port: 67},
					func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
						select {
						case requests <- packet:
						default:
						}

						if packet.MessageType() != dhcpv4.MessageTypeRequest || responseType == 0 {
							return
						}

						reply, replyErr := dhcpv4.NewReplyFromRequest(
							packet,
							dhcpv4.WithMessageType(responseType),
							dhcpv4.WithYourIP(address),
							dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IPv4(192, 0, 2, 1))),
							dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
							dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Minute)),
						)
						if replyErr == nil {
							_, _ = conn.WriteTo(reply.ToBytes(), peer)
						}
					},
				)
				if err != nil {
					t.Fatal(err)
				}

				go func() { _ = server.Serve() }()
				t.Cleanup(func() { _ = server.Close() })
				cached := LeaseInfo{
					IP:               append(net.IP(nil), address...),
					LinkIndex:        clientLink.Index + 100,
					LinkHardwareAddr: append(net.HardwareAddr(nil), clientLink.HardwareAddr...),
					ExpiresAt:        time.Now().Add(800 * time.Millisecond),
				}
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				client := StartDHCPClient(
					ctx,
					slog.New(
						slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}),
					),
					DHCPConfig{
						Iface:          clientInterface,
						CachedLease:    &cached,
						ClientID:       caseClientID,
						RequestTimeout: 100 * time.Millisecond,
						InitialBackoff: 50 * time.Millisecond,
					},
				)
				cached.IP[0] = 203
				deadline := time.After(2 * time.Second)

				for {
					var packet *dhcpv4.DHCPv4
					select {
					case packet = <-requests:
						if !bytes.Equal(
							packet.Options.Get(dhcpv4.OptionClientIdentifier),
							caseClientID,
						) {
							continue
						}
					case <-deadline:
						t.Fatalf(
							"restart request not received; client state: %+v; client log: %s",
							client.LastLease(),
							logs.String(),
						)
					}

					if packet.MessageType() != dhcpv4.MessageTypeRequest ||
						!packet.IsBroadcast() || !packet.ClientIPAddr.Equal(net.IPv4zero) ||
						!packet.RequestedIPAddress().Equal(address) ||
						packet.Options.Has(dhcpv4.OptionServerIdentifier) ||
						!bytes.Equal(
							packet.Options.Get(dhcpv4.OptionClientIdentifier),
							caseClientID,
						) {
						t.Fatalf(
							"invalid restart packet: %s\nclient state: %+v\nclient log: %s",
							packet.Summary(),
							client.LastLease(),
							logs.String(),
						)
					}

					break
				}

				select {
				case event := <-client.Events:
					if responseType == dhcpv4.MessageTypeAck {
						if event.State != LeaseBound || !event.IP.Equal(address) ||
							event.LinkIndex != clientLink.Index || !event.ExpiresAt.After(
							cached.ExpiresAt,
						) {
							t.Fatalf("ACK event = %+v", event)
						}
					} else if event.State != LeaseExpired {
						t.Fatalf("rejected or expired cache event = %+v", event)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("restart outcome not published")
				}

				if responseType == dhcpv4.MessageTypeAck {
					return
				}

				if responseType == 0 && time.Now().Before(cached.ExpiresAt) {
					t.Fatal("saved address expired before its original deadline")
				}

				deadline = time.After(2 * time.Second)

				for {
					select {
					case packet := <-requests:
						if bytes.Equal(
							packet.Options.Get(dhcpv4.OptionClientIdentifier),
							caseClientID,
						) &&
							packet.MessageType() == dhcpv4.MessageTypeDiscover {
							return
						}
					case <-deadline:
						t.Fatal("normal DORA did not start after cache rejection")
					}
				}
			},
		)
	}

	t.Run(
		"INIT-REBOOT-DISCOVER",
		func(t *testing.T) {
			logs := &dhcpRestartLog{}
			offered := net.IPv4(192, 0, 2, 9)
			serverIdentifier := net.IPv4(192, 0, 2, 1)
			server, err := server4.NewServer(
				serverInterface,
				&net.UDPAddr{IP: net.IPv4zero, Port: 67},
				func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
					responseType := dhcpv4.MessageTypeOffer
					if packet.MessageType() == dhcpv4.MessageTypeRequest {
						if !packet.Options.Has(dhcpv4.OptionServerIdentifier) {
							return
						}

						responseType = dhcpv4.MessageTypeAck
					}

					reply, replyErr := dhcpv4.NewReplyFromRequest(
						packet,
						dhcpv4.WithMessageType(responseType),
						dhcpv4.WithYourIP(offered),
						dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIdentifier)),
						dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
						dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Minute)),
					)
					if replyErr == nil {
						_, _ = conn.WriteTo(reply.ToBytes(), peer)
					}
				},
			)
			if err != nil {
				t.Fatal(err)
			}

			go func() { _ = server.Serve() }()
			t.Cleanup(func() { _ = server.Close() })
			cached := LeaseInfo{
				IP:               append(net.IP(nil), address...),
				LinkHardwareAddr: append(net.HardwareAddr(nil), clientLink.HardwareAddr...),
				ExpiresAt:        time.Now().Add(time.Hour),
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			client := StartDHCPClient(
				ctx,
				slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				DHCPConfig{
					Iface:           clientInterface,
					CachedLease:     &cached,
					ClientID:        append(append([]byte(nil), clientID...), 0xfe),
					RequestTimeout:  5 * time.Second,
					InitialBackoff:  3 * time.Second,
					DiscoverTimeout: time.Second,
					RestartWindow:   300 * time.Millisecond,
				},
			)
			started := time.Now()
			deadline := time.After(10 * time.Second)

			for {
				select {
				case event := <-client.Events:
					if event.State != LeaseBound {
						continue
					}

					if !event.IP.Equal(offered) {
						t.Fatalf("LeaseBound event = %+v", event)
					}

					if elapsed := time.Since(started); elapsed > 2*time.Second {
						t.Fatalf("LeaseBound elapsed = %s", elapsed)
					}

					return
				case <-deadline:
					t.Fatalf("LeaseBound deadline: %+v; %s", client.LastLease(), logs.String())
				}
			}
		},
	)

	for _, delayedType := range []dhcpv4.MessageType{
		dhcpv4.MessageTypeDiscover,
		dhcpv4.MessageTypeRequest,
	} {
		t.Run(
			"INIT-REBOOT-DISCOVER-expiry-"+delayedType.String(),
			func(t *testing.T) {
				logs := &dhcpRestartLog{}
				const responseDelay = 4 * time.Second
				server, err := server4.NewServer(
					serverInterface,
					&net.UDPAddr{IP: net.IPv4zero, Port: 67},
					func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
						responseType := dhcpv4.MessageTypeOffer
						if packet.MessageType() == dhcpv4.MessageTypeRequest {
							if !packet.Options.Has(dhcpv4.OptionServerIdentifier) {
								return
							}

							responseType = dhcpv4.MessageTypeAck
						}

						if packet.MessageType() == delayedType {
							time.Sleep(responseDelay)
						}

						reply, replyErr := dhcpv4.NewReplyFromRequest(
							packet,
							dhcpv4.WithMessageType(responseType),
							dhcpv4.WithYourIP(net.IPv4(192, 0, 2, 9)),
							dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IPv4(192, 0, 2, 1))),
							dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
							dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Minute)),
						)
						if replyErr == nil {
							_, _ = conn.WriteTo(reply.ToBytes(), peer)
						}
					},
				)
				if err != nil {
					t.Fatal(err)
				}

				go func() { _ = server.Serve() }()
				t.Cleanup(func() { _ = server.Close() })
				expiresAt := time.Now().Add(2 * time.Second)
				cached := LeaseInfo{
					IP:               append(net.IP(nil), address...),
					LinkHardwareAddr: append(net.HardwareAddr(nil), clientLink.HardwareAddr...),
					ExpiresAt:        expiresAt,
				}
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				client := StartDHCPClient(
					ctx,
					slog.New(
						slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}),
					),
					DHCPConfig{
						Iface:       clientInterface,
						CachedLease: &cached,
						ClientID: append(
							append([]byte(nil), clientID...),
							byte(delayedType),
							0xfd,
						),
						RequestTimeout:  100 * time.Millisecond,
						InitialBackoff:  50 * time.Millisecond,
						DiscoverTimeout: 10 * time.Second,
						RestartWindow:   300 * time.Millisecond,
					},
				)
				deadline := time.After(3 * time.Second)

				for {
					select {
					case event := <-client.Events:
						if (event.State == LeaseBound ||
							event.State == LeaseRenewing ||
							event.State == LeaseRebinding) &&
							event.IP.Equal(address) {
							continue
						}

						if event.State != LeaseExpired {
							t.Fatalf("Events = %+v", event)
						}

						if elapsed := time.Since(expiresAt); elapsed > time.Second {
							t.Fatalf("LeaseExpired elapsed after ExpiresAt = %s", elapsed)
						}

						return
					case <-deadline:
						t.Fatalf(
							"LeaseExpired deadline: %+v; %s",
							client.LastLease(),
							logs.String(),
						)
					}
				}
			},
		)
	}
}

type dhcpRestartLog struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (l *dhcpRestartLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.buffer.Write(p)
}

func (l *dhcpRestartLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.buffer.String()
}

func TestDHCPRestartReportsMissingInterface(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cached := LeaseInfo{
		IP:               net.IPv4(192, 0, 2, 8),
		LinkHardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1},
		ExpiresAt:        time.Now().Add(time.Minute),
	}
	client := StartDHCPClient(
		ctx,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		DHCPConfig{
			Iface:          "missing-dhcp-restart-interface",
			CachedLease:    &cached,
			InitialBackoff: time.Millisecond,
		},
	)
	select {
	case event := <-client.Events:
		if event.State != LeaseExpired || event.Err == nil {
			t.Fatalf("missing interface event = %+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("missing interface was not reported")
	}
}

func recoveryTestLink(t *testing.T) *net.Interface {
	t.Helper()
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}

	for i := range links {
		if len(links[i].HardwareAddr) != 0 {
			return &links[i]
		}
	}

	t.Skip("no interface with a hardware address")

	return nil
}

func TestLeaseRecoveryStoreRoundTripAndIsolation(t *testing.T) {
	link := recoveryTestLink(t)
	directory := filepath.Join(t.TempDir(), "leases")
	store, err := NewLeaseRecoveryStore(directory)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	v4 := LeaseInfo{
		State:            LeaseBound,
		LinkHardwareAddr: link.HardwareAddr,
		IP:               net.IPv4(192, 0, 2, 8),
		PrefixLen:        24,
		Gateway:          net.IPv4(192, 0, 2, 1),
		Server:           net.IPv4(192, 0, 2, 1),
		LeaseTime:        time.Hour,
		AcquiredAt:       now,
		RenewAt:          now.Add(30 * time.Minute),
		RebindAt:         now.Add(45 * time.Minute),
		ExpiresAt:        now.Add(time.Hour),
	}
	clientID := []byte{0xff, 1, 2, 3}
	if err := store.SaveDHCPv4("provider/a", link.Name, clientID, v4); err != nil {
		t.Fatal(err)
	}

	duid := []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 1}
	v6 := DHCPv6PDLease{
		LinkName:         link.Name,
		LinkIndex:        link.Index,
		LinkHardwareAddr: link.HardwareAddr,
		DUID:             duid,
		IAID:             7,
		ServerID:         []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 2},
		AcquiredAt:       now,
		RenewAt:          now.Add(30 * time.Minute),
		RebindAt:         now.Add(45 * time.Minute),
		RequestPrefix:    true,
		Prefixes: []DelegatedPrefix{
			{
				Prefix:         netip.MustParsePrefix("2001:db8:1::/56"),
				PreferredUntil: now.Add(50 * time.Minute),
				ValidUntil:     now.Add(time.Hour),
			},
		},
	}
	if err := store.SaveDHCPv6("provider/a", v6); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 2 || entries[0].Name() == entries[1].Name() {
		t.Fatalf("saved files = %v", entries)
	}

	loaded4, err := store.LoadDHCPv4("provider/a", link, clientID)
	if err != nil {
		t.Fatal(err)
	}

	if !loaded4.IP.Equal(v4.IP) || loaded4.LinkIndex != link.Index || loaded4.Err != nil ||
		loaded4.InvalidationEpoch != 0 ||
		!loaded4.ExpiresAt.After(time.Now().Add(59*time.Minute)) {
		t.Fatalf("loaded DHCPv4 assignment = %+v", loaded4)
	}

	loaded6, err := store.LoadDHCPv6(
		"provider/a",
		link,
		DHCPv6PDConfig{
			Iface:         link.Name,
			DUID:          duid,
			IAID:          7,
			RequestPrefix: true,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	if loaded6.LinkIndex != link.Index || len(loaded6.Prefixes) != 1 ||
		loaded6.Prefixes[0].Prefix != v6.Prefixes[0].Prefix {
		t.Fatalf("loaded DHCPv6 assignment = %+v", loaded6)
	}

	if err := store.Delete("provider/a", LeaseProtocolDHCPv4); err != nil {
		t.Fatal(err)
	}

	if _, err := store.LoadDHCPv4("provider/a", link, clientID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted DHCPv4 load = %v", err)
	}

	if _, err := store.LoadDHCPv6(
		"provider/a",
		link,
		DHCPv6PDConfig{Iface: link.Name, DUID: duid, IAID: 7, RequestPrefix: true},
	); err != nil {
		t.Fatalf("DHCPv4 deletion changed DHCPv6: %v", err)
	}
}

func TestLeaseRecoveryStoreRejectsIdentityAndCorruption(t *testing.T) {
	link := recoveryTestLink(t)
	directory := filepath.Join(t.TempDir(), "leases")
	store, err := NewLeaseRecoveryStore(directory)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	lease := LeaseInfo{
		State:            LeaseBound,
		LinkHardwareAddr: link.HardwareAddr,
		IP:               net.IPv4(192, 0, 2, 8),
		PrefixLen:        24,
		LeaseTime:        time.Hour,
		AcquiredAt:       now,
		ExpiresAt:        now.Add(time.Hour),
	}
	if err := store.SaveDHCPv4("provider", link.Name, []byte{1, 2}, lease); err != nil {
		t.Fatal(err)
	}

	if _, err := store.LoadDHCPv4("provider", link, []byte{1, 3}); err == nil {
		t.Fatal("accepted a different client ID")
	}

	changed := *link
	changed.HardwareAddr = append(net.HardwareAddr(nil), link.HardwareAddr...)
	changed.HardwareAddr[0] ^= 1
	if _, err := store.LoadDHCPv4("provider", &changed, []byte{1, 2}); err == nil {
		t.Fatal("accepted a different hardware address")
	}

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(directory, entries[0].Name())
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.LoadDHCPv4("provider", link, []byte{1, 2}); err == nil {
		t.Fatal("accepted a corrupt record")
	}
}

func TestLeaseRecoveryClockElapsed(t *testing.T) {
	start := time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)
	saved := LeaseClockSnapshot{WallTime: start, BootID: "boot-a", Uptime: time.Hour}
	current := LeaseClockSnapshot{
		WallTime: start.Add(-time.Hour),
		BootID:   "boot-a",
		Uptime:   time.Hour + time.Minute,
	}
	elapsed, err := leaseElapsed(saved, current)
	if err != nil || elapsed != time.Minute {
		t.Fatalf("same boot elapsed = %s, %v", elapsed, err)
	}

	deadline := rebaseLeaseDeadline(start.Add(10*time.Minute), saved, current, elapsed)
	if got := deadline.Sub(current.WallTime); got != 9*time.Minute {
		t.Fatalf("remaining validity = %s", got)
	}

	current.Uptime = saved.Uptime - 1
	if _, err := leaseElapsed(saved, current); err == nil {
		t.Fatal("accepted backward uptime")
	}

	current.BootID = "boot-b"
	if _, err := leaseElapsed(saved, current); err == nil {
		t.Fatal("accepted backward wall time after reboot")
	}
}

func savePruneTestRecord(
	t *testing.T,
	store *LeaseRecoveryStore,
	link *net.Interface,
	connectionID string,
	protocol LeaseProtocol,
) string {
	t.Helper()
	before, err := os.ReadDir(store.directory)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}

	previous := make(map[string]bool, len(before))
	for _, entry := range before {
		previous[entry.Name()] = true
	}

	now := time.Now()
	switch protocol {
	case LeaseProtocolDHCPv4:
		lease := LeaseInfo{
			State:            LeaseBound,
			LinkHardwareAddr: link.HardwareAddr,
			IP:               net.IPv4(192, 0, 2, 8),
			PrefixLen:        24,
			LeaseTime:        time.Hour,
			AcquiredAt:       now,
			ExpiresAt:        now.Add(time.Hour),
		}
		err = store.SaveDHCPv4(connectionID, link.Name, []byte{1, 2, 3}, lease)
	case LeaseProtocolDHCPv6:
		lease := DHCPv6PDLease{
			LinkName:         link.Name,
			LinkHardwareAddr: link.HardwareAddr,
			DUID:             []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 1},
			IAID:             7,
			ServerID:         []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 2},
			AcquiredAt:       now,
			RenewAt:          now.Add(30 * time.Minute),
			RebindAt:         now.Add(45 * time.Minute),
			RequestPrefix:    true,
			Prefixes: []DelegatedPrefix{
				{
					Prefix:         netip.MustParsePrefix("2001:db8:1::/56"),
					PreferredUntil: now.Add(50 * time.Minute),
					ValidUntil:     now.Add(time.Hour),
				},
			},
		}
		err = store.SaveDHCPv6(connectionID, lease)
	default:
		t.Fatalf("unsupported protocol %s", protocol)
	}

	if err != nil {
		t.Fatal(err)
	}

	after, err := os.ReadDir(store.directory)
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range after {
		if !previous[entry.Name()] {
			return filepath.Join(store.directory, entry.Name())
		}
	}

	t.Fatal("saved lease record was not created")

	return ""
}

func TestLeaseRecoveryPruneUnconfigured(t *testing.T) {
	link := recoveryTestLink(t)
	root := t.TempDir()
	wan, err := NewLeaseRecoveryStore(filepath.Join(root, "wan"))
	if err != nil {
		t.Fatal(err)
	}

	roles, err := NewLeaseRecoveryStore(filepath.Join(root, "roles"))
	if err != nil {
		t.Fatal(err)
	}

	active4 := savePruneTestRecord(t, wan, link, "provider-a", LeaseProtocolDHCPv4)
	active6 := savePruneTestRecord(t, wan, link, "provider-a", LeaseProtocolDHCPv6)
	removed4 := savePruneTestRecord(t, wan, link, "provider-b", LeaseProtocolDHCPv4)
	removed6 := savePruneTestRecord(t, wan, link, "provider-b", LeaseProtocolDHCPv6)
	role := savePruneTestRecord(t, roles, link, "provider-b", LeaseProtocolDHCPv4)
	if err := wan.PruneUnconfigured(map[string]bool{"provider-a": true}); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{active4, active6, role} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("retained record %s: %v", path, err)
		}
	}

	for _, path := range []string{removed4, removed6} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("removed record %s: %v", path, err)
		}
	}

	if present, err := wan.Has("provider-a", LeaseProtocolDHCPv4); err != nil || !present {
		t.Fatalf("active record present=%t, err=%v", present, err)
	}

	if present, err := wan.Has("provider-b", LeaseProtocolDHCPv4); err != nil || present {
		t.Fatalf("removed record present=%t, err=%v", present, err)
	}
}

func TestLeaseRecoveryPruneRetainsMalformedFiles(t *testing.T) {
	link := recoveryTestLink(t)
	store, err := NewLeaseRecoveryStore(filepath.Join(t.TempDir(), "wan"))
	if err != nil {
		t.Fatal(err)
	}

	removed := savePruneTestRecord(t, store, link, "removed", LeaseProtocolDHCPv4)
	corrupt := savePruneTestRecord(t, store, link, "corrupt", LeaseProtocolDHCPv4)
	if err := os.WriteFile(corrupt, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	unknown := filepath.Join(store.directory, "unknown.txt")
	if err := os.WriteFile(unknown, []byte("leave alone"), 0o600); err != nil {
		t.Fatal(err)
	}

	symlink := savePruneTestRecord(t, store, link, "symlink", LeaseProtocolDHCPv4)
	if err := os.Remove(symlink); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(unknown, symlink); err != nil {
		t.Fatal(err)
	}

	misplaced := savePruneTestRecord(t, store, link, "misplaced", LeaseProtocolDHCPv4)
	other := savePruneTestRecord(t, store, link, "other", LeaseProtocolDHCPv4)
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}

	if err := os.Rename(misplaced, other); err != nil {
		t.Fatal(err)
	}

	if err := store.PruneUnconfigured(nil); err == nil {
		t.Fatal("malformed files did not produce an error")
	}

	if _, err := os.Stat(removed); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("valid removed record: %v", err)
	}

	for _, path := range []string{corrupt, unknown, symlink, other} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("malformed file %s was removed: %v", path, err)
		}
	}

	if present, err := store.Has("corrupt", LeaseProtocolDHCPv4); err == nil || present {
		t.Fatalf("corrupt record present=%t, err=%v", present, err)
	}
}

func TestActiveTier(t *testing.T) {
	t.Parallel()

	members := []TierMember{
		{Name: "isp1", Tier: 0},
		{Name: "webpass", Tier: 0},
		{Name: "monkeybrains", Tier: 1},
		{Name: "astount", Tier: 2},
	}

	cases := []struct {
		name        string
		health      HealthStates
		wantTier    uint8
		wantHealthy bool
	}{
		{
			name:        "no verdict recorded reads healthy and activates the first tier",
			health:      HealthStates{},
			wantTier:    0,
			wantHealthy: true,
		},
		{
			name: "one healthy member in the first tier keeps it active",
			health: HealthStates{
				"isp1":         HealthStateUnhealthy,
				"webpass":      HealthStateHealthy,
				"monkeybrains": HealthStateHealthy,
				"astount":      HealthStateHealthy,
			},
			wantTier:    0,
			wantHealthy: true,
		},
		{
			name: "the first tier going unhealthy activates the next one that is not",
			health: HealthStates{
				"isp1":         HealthStateUnhealthy,
				"webpass":      HealthStateUnhealthy,
				"monkeybrains": HealthStateHealthy,
				"astount":      HealthStateHealthy,
			},
			wantTier:    1,
			wantHealthy: true,
		},
		{
			name: "an empty tier is skipped rather than activated",
			health: HealthStates{
				"isp1":         HealthStateUnhealthy,
				"webpass":      HealthStateUnhealthy,
				"monkeybrains": HealthStateUnhealthy,
				"astount":      HealthStateHealthy,
			},
			wantTier:    2,
			wantHealthy: true,
		},
		{
			name: "no healthy member anywhere activates no tier",
			health: HealthStates{
				"isp1":         HealthStateUnhealthy,
				"webpass":      HealthStateUnhealthy,
				"monkeybrains": HealthStateUnhealthy,
				"astount":      HealthStateUnhealthy,
			},
			wantTier:    0,
			wantHealthy: false,
		},
	}
	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				gotTier, gotHealthy := ActiveTier(members, tc.health)
				if gotHealthy != tc.wantHealthy {
					t.Fatalf("healthy = %v, want %v", gotHealthy, tc.wantHealthy)
				}

				if gotHealthy && gotTier != tc.wantTier {
					t.Fatalf("active tier = %d, want %d", gotTier, tc.wantTier)
				}
			},
		)
	}
}

func TestActiveTierWithNoMembers(t *testing.T) {
	t.Parallel()

	if _, healthy := ActiveTier(nil, HealthStates{}); healthy {
		t.Fatal("an empty member list reported a healthy tier")
	}
}

// TestActiveTierPicksTheLowestTierRegardlessOfMemberOrder pins that the
// function selects by tier value, not by encounter order. Production feeds
// members in name order (isp1, monkeybrains, webpass), which does not match
// ascending tier order the way TestActiveTier's shared fixture happens to; a
// healthy tier-1 member encountered before a healthy tier-0 member must not
// win just because it was seen first.
func TestActiveTierPicksTheLowestTierRegardlessOfMemberOrder(t *testing.T) {
	t.Parallel()

	members := []TierMember{
		{Name: "isp1", Tier: 0},
		{Name: "monkeybrains", Tier: 1},
		{Name: "webpass", Tier: 0},
	}
	health := HealthStates{
		"isp1":         HealthStateUnhealthy,
		"monkeybrains": HealthStateHealthy,
		"webpass":      HealthStateHealthy,
	}

	gotTier, gotHealthy := ActiveTier(members, health)
	if !gotHealthy {
		t.Fatal("healthy = false, want true")
	}

	if gotTier != 0 {
		t.Fatalf("active tier = %d, want 0", gotTier)
	}
}
