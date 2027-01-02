package dhcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/netstate"
)

type fakeLinkOps struct {
	mu   sync.Mutex
	link LinkInfo
	err  error
}

type notifyingClock struct {
	*clock.Fake

	timerCreated chan time.Duration
}

func newNotifyingClock(start time.Time) *notifyingClock {
	return &notifyingClock{
		Fake:         clock.NewFake(start),
		timerCreated: make(chan time.Duration, 8),
	}
}

func (c *notifyingClock) NewTimer(duration time.Duration) clock.Timer {
	timer := c.Fake.NewTimer(duration)
	select {
	case c.timerCreated <- duration:
	default:
	}

	return timer
}

func (f *fakeLinkOps) LookupLink(string) (LinkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.link, f.err
}

func (f *fakeLinkOps) set(link LinkInfo) {
	f.mu.Lock()
	f.link = link
	f.mu.Unlock()
}

type fakeDHCPv4Transport struct {
	hwAddr   net.HardwareAddr
	discover func(context.Context, []byte) (DHCPv4Message, error)
	request  func(context.Context, DHCPv4Message, []byte) (DHCPv4Message, error)
	renew    func(context.Context, LeaseInfo, []byte) (DHCPv4Message, error)
	rebind   func(context.Context, LeaseInfo, []byte) (DHCPv4Message, error)
	restart  func(context.Context, net.IP, []byte) (DHCPv4Message, error)
}

func (t *fakeDHCPv4Transport) InterfaceAddr() net.HardwareAddr { return t.hwAddr }
func (t *fakeDHCPv4Transport) Close() error                    { return nil }

func (t *fakeDHCPv4Transport) DiscoverOffer(
	ctx context.Context,
	clientID []byte,
) (DHCPv4Message, error) {
	return t.discover(ctx, clientID)
}

func (t *fakeDHCPv4Transport) RequestFromOffer(
	ctx context.Context,
	offer DHCPv4Message,
	clientID []byte,
) (DHCPv4Message, error) {
	return t.request(ctx, offer, clientID)
}

func (t *fakeDHCPv4Transport) Renew(
	ctx context.Context,
	current LeaseInfo,
	clientID []byte,
) (DHCPv4Message, error) {
	return t.renew(ctx, current, clientID)
}

func (t *fakeDHCPv4Transport) Rebind(
	ctx context.Context,
	current LeaseInfo,
	clientID []byte,
) (DHCPv4Message, error) {
	return t.rebind(ctx, current, clientID)
}

func (t *fakeDHCPv4Transport) SendRestartRequest(
	ctx context.Context,
	requestedIP net.IP,
	clientID []byte,
) (DHCPv4Message, error) {
	return t.restart(ctx, requestedIP, clientID)
}

type fakeNDPSocket struct {
	mu     sync.Mutex
	calls  int
	raFn   func(call int) (RouterAdvertisement, error)
	closed bool
}

func (s *fakeNDPSocket) ReceiveRA(
	_ context.Context,
	_ time.Duration,
	_ bool,
) (RouterAdvertisement, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()

	return s.raFn(call)
}

func (s *fakeNDPSocket) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()

	return nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestDHCPv4MessageValidationAndTimers(t *testing.T) {
	t.Parallel()

	valid := DHCPv4Message{
		Type:       DHCPv4MessageAck,
		YourIP:     net.IPv4(198, 51, 100, 10),
		SubnetMask: net.CIDRMask(24, 32),
		Gateway:    net.IPv4(198, 51, 100, 1),
		Server:     net.IPv4(198, 51, 100, 1),
		DNS:        []net.IP{net.IPv4(1, 1, 1, 1), net.IPv4zero},
		LeaseTime:  time.Hour,
	}
	if err := ValidateDHCPv4Message(valid); err != nil {
		t.Fatalf("ValidateDHCPv4Message valid: %v", err)
	}

	requestedAt := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	info := DHCPv4MessageToLeaseInfo(LeaseBound, valid, requestedAt, requestedAt)
	if info.PrefixLen != 24 {
		t.Fatalf("PrefixLen = %d, want 24", info.PrefixLen)
	}

	if info.RenewAt != requestedAt.Add(30*time.Minute) {
		t.Fatalf("RenewAt = %v, want +30m", info.RenewAt)
	}

	if info.RebindAt != requestedAt.Add(52*time.Minute+30*time.Second) {
		t.Fatalf("RebindAt = %v, want +52m30s", info.RebindAt)
	}

	if len(info.DNS) != 1 || info.DNS[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("DNS = %v, want [1.1.1.1]", info.DNS)
	}

	badLease := valid
	badLease.LeaseTime = 0
	if !errors.Is(ValidateDHCPv4Message(badLease), ErrMissingDHCPLeaseTime) {
		t.Fatalf("expected ErrMissingDHCPLeaseTime for zero lease time")
	}

	badRoute := valid
	badRoute.HasClasslessRoute = true
	if !errors.Is(ValidateDHCPv4Message(badRoute), ErrEmptyDHCPClasslessRoute) {
		t.Fatalf("expected ErrEmptyDHCPClasslessRoute")
	}
}

func TestDHCPv4AcquireAndRenewWithFakeClock(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newNotifyingClock(start)
	mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	links := &fakeLinkOps{
		link: LinkInfo{Index: 4, Name: "enwan0", HardwareAddr: mac, Up: true, Running: true},
	}

	renewed := make(chan struct{}, 1)
	ack := DHCPv4Message{
		Type:       DHCPv4MessageAck,
		YourIP:     net.IPv4(198, 51, 100, 20),
		SubnetMask: net.CIDRMask(24, 32),
		Gateway:    net.IPv4(198, 51, 100, 1),
		Server:     net.IPv4(198, 51, 100, 1),
		LeaseTime:  time.Minute,
	}
	transport := &fakeDHCPv4Transport{
		hwAddr: mac,
		discover: func(context.Context, []byte) (DHCPv4Message, error) {
			return DHCPv4Message{
				Type:   DHCPv4MessageOffer,
				YourIP: ack.YourIP,
				Server: ack.Server,
			}, nil
		},
		request: func(context.Context, DHCPv4Message, []byte) (DHCPv4Message, error) {
			return ack, nil
		},
		renew: func(context.Context, LeaseInfo, []byte) (DHCPv4Message, error) {
			select {
			case renewed <- struct{}{}:
			default:
			}

			return DHCPv4Message{Type: DHCPv4MessageNak, Server: ack.Server}, nil
		},
		rebind: func(context.Context, LeaseInfo, []byte) (DHCPv4Message, error) {
			return ack, nil
		},
		restart: func(context.Context, net.IP, []byte) (DHCPv4Message, error) {
			return ack, nil
		},
	}

	client := NewClient4(Client4Deps{
		Config: Config{Iface: "enwan0"},
		Log:    discardLogger(),
		Clock:  clk,
		Links:  links,
		Opener: func(*LeaseInfo, time.Duration, int) (DHCPv4Transport, error) {
			return transport, nil
		},
		BackoffJitter: func(time.Duration) time.Duration { return 0 },
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	if err := client.captureOrigin(); err != nil {
		t.Fatalf("captureOrigin: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		client.bound(ctx, &dhcp4Lease{message: ack, requestedAt: clk.Now()})
	}()

	first := <-client.Events
	if first.State != LeaseBound || !first.IP.Equal(ack.YourIP) {
		t.Fatalf("first event = %+v, want bound %s", first, ack.YourIP)
	}

	<-clk.timerCreated
	clk.Advance(30 * time.Second)
	<-renewed
	<-done

	last := client.LastLease()
	if last.State != LeaseExpired {
		t.Fatalf("last state = %v, want LeaseExpired after NAK", last.State)
	}
}

func TestDHCPv4LeaseMatchesLink(t *testing.T) {
	t.Parallel()

	mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x0a}
	links := &fakeLinkOps{
		link: LinkInfo{Index: 5, Name: "enwan0", HardwareAddr: mac},
	}
	lease := LeaseInfo{LinkIndex: 5, LinkHardwareAddr: mac}
	ok, err := LeaseMatchesLink(lease, "enwan0", links)
	if err != nil || !ok {
		t.Fatalf("LeaseMatchesLink = (%v, %v), want (true, nil)", ok, err)
	}

	links.set(LinkInfo{
		Index:        9,
		Name:         "enwan0",
		HardwareAddr: mac,
	})
	ok, err = LeaseMatchesLink(lease, "enwan0", links)
	if err != nil || ok {
		t.Fatalf("LeaseMatchesLink after index change = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestDHCPv6PDStorePrefix(t *testing.T) {
	t.Parallel()

	store := NewDHCPv6PDStore()
	if _, ok := store.Prefix("enwan0"); ok {
		t.Fatal("empty store returned a prefix")
	}

	want := netip.MustParsePrefix("2001:db8:100::/56")
	store.Set(
		"enwan0",
		DHCPv6PDLease{
			Prefixes: []DelegatedPrefix{{Prefix: netip.MustParsePrefix("2001:db8:100::1/56")}},
		},
	)
	got, ok := store.Prefix("enwan0")
	if !ok || got != want {
		t.Fatalf("Prefix = (%v, %v), want (%v, true)", got, ok, want)
	}

	store.Delete("enwan0")
	if _, ok := store.Prefix("enwan0"); ok {
		t.Fatal("deleted interface still returned a prefix")
	}
}

func TestParseDHCPv6ReplyPreservesOmittedAndHandlesNoBinding(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	duid := []byte{0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	serverID := []byte{0x00, 0x03, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	link := LinkInfo{Index: 3, Name: "enwan0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	cfg := DHCPv6PDConfig{Iface: "enwan0", DUID: duid, IAID: 1, RequestPrefix: true, UseDNS: true}

	existingPrefix := netip.MustParsePrefix("2001:db8:3::/56")
	previous := &DHCPv6PDLease{
		Prefixes: []DelegatedPrefix{
			{
				Prefix:         existingPrefix,
				PreferredUntil: now.Add(30 * time.Minute),
				ValidUntil:     now.Add(time.Hour),
			},
		},
	}
	updatedPrefix := netip.MustParsePrefix("2001:db8:1::/56")
	reply := DHCPv6Message{
		MessageType: DHCPv6MessageReply,
		ClientID:    duid,
		ServerID:    serverID,
		DNS: []netip.Addr{
			netip.MustParseAddr("2001:4860:4860::8888"),
			netip.MustParseAddr("ff02::1"),
		},
		IAPD: []DHCPv6IAPDOption{
			{
				IAID: 1,
				Prefixes: []DHCPv6PrefixOption{
					{
						Prefix:            updatedPrefix,
						PreferredLifetime: time.Hour,
						ValidLifetime:     2 * time.Hour,
					},
				},
			},
		},
	}

	lease, err := ParseDHCPv6Reply(reply, cfg, serverID, link, previous, now)
	if err != nil {
		t.Fatalf("ParseDHCPv6Reply: %v", err)
	}

	if len(lease.Prefixes) != 2 {
		t.Fatalf("Prefixes len = %d, want 2", len(lease.Prefixes))
	}

	if len(lease.DNS) != 1 || lease.DNS[0] != netip.MustParseAddr("2001:4860:4860::8888") {
		t.Fatalf("DNS = %v, want single unicast server", lease.DNS)
	}

	noBinding := reply
	noBinding.IAPD = []DHCPv6IAPDOption{
		{
			IAID:       1,
			HasStatus:  true,
			StatusCode: DHCPv6StatusNoBinding,
		},
	}
	_, err = ParseDHCPv6Reply(noBinding, cfg, serverID, link, previous, now)
	if !errors.Is(err, ErrDHCPv6NoBinding) {
		t.Fatalf("error = %v, want ErrDHCPv6NoBinding", err)
	}
}

func TestAdvertiseSelectorPreferenceAndImmediate(t *testing.T) {
	t.Parallel()

	selector := NewAdvertiseSelector(func(msg DHCPv6Message) bool { return len(msg.ServerID) > 0 })
	if selector.Match(DHCPv6Message{
		ServerID:      []byte{1},
		HasPreference: true,
		Preference:    10,
	}) {
		t.Fatal("low-preference Advertise completed immediately")
	}

	if selector.Match(DHCPv6Message{
		ServerID:      []byte{2},
		HasPreference: true,
		Preference:    50,
	}) {
		t.Fatal("mid-preference Advertise completed immediately")
	}

	best, ok := selector.TakeBest()
	if !ok || best.Preference != 50 {
		t.Fatalf("best = (%v, %v), want preference 50", best, ok)
	}

	if !selector.Match(DHCPv6Message{
		ServerID:      []byte{3},
		HasPreference: true,
		Preference:    DHCPv6MaxPreference,
	}) {
		t.Fatal("preference 255 Advertise did not complete immediately")
	}
}

func TestRAReadinessAndRetry(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	events := make(chan netstate.Event, 4)
	events <- netstate.Event{
		Kind:  netstate.EvAddrAdded,
		CIDR:  "fe80::1/64",
		Flags: netstate.IFAFTentative,
	}
	events <- netstate.Event{
		Kind:  netstate.EvAddrAdded,
		CIDR:  "fe80::2/64",
		Flags: netstate.IFAFDADFailed,
	}
	events <- netstate.Event{Kind: netstate.EvAddrAdded, CIDR: "fe80::3/64", Flags: 0}
	if err := WaitLinkLocalFromEvents(ctx, discardLogger(), "enwan0", events); err != nil {
		t.Fatalf("WaitLinkLocalFromEvents: %v", err)
	}

	attempts := 0
	client, err := OpenWithLinkLocalRetry(
		ctx,
		discardLogger(),
		"enwan0",
		func(_ string, _ *slog.Logger) (io.Closer, error) {
			attempts++
			if attempts == 1 {
				return nil, fmt.Errorf("bind: %w", syscall.EADDRNOTAVAIL)
			}

			return &fakeNDPSocket{}, nil
		},
		func(context.Context, *slog.Logger, string, int) error {
			return nil
		},
	)
	if err != nil || client == nil || attempts != 2 {
		t.Fatalf(
			"OpenWithLinkLocalRetry = (%v, %v, %d), want (client, nil, 2)",
			client,
			err,
			attempts,
		)
	}

	links := &fakeLinkOps{link: LinkInfo{Index: 7, Name: "enwan0"}}
	sock := &fakeNDPSocket{
		raFn: func(call int) (RouterAdvertisement, error) {
			if call == 1 {
				return RouterAdvertisement{OtherConfiguration: true}, nil
			}

			return RouterAdvertisement{ManagedConfiguration: true}, nil
		},
	}
	clk := newNotifyingClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	raCtx, raCancel := context.WithCancel(t.Context())
	defer raCancel()
	okCh := make(chan bool, 1)
	go func() {
		okCh <- WaitDHCPv6RAWithSolicitor(
			raCtx,
			discardLogger(),
			"enwan0",
			7,
			true,
			sock,
			links,
			clk,
		)
	}()
	<-clk.timerCreated
	clk.Advance(NDPInitialRSInterval)
	if !<-okCh {
		t.Fatal("WaitDHCPv6RAWithSolicitor returned false for ManagedConfiguration=true")
	}
}

func TestLeaseRecordEncodeDecode(t *testing.T) {
	t.Parallel()

	record := LeaseRecord{
		ConnectionID:     "wan-isp1",
		Protocol:         LeaseProtocolDHCPv4,
		InterfaceName:    "enwan0",
		LinkHardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		ProtocolIdentity: []byte{0x01, 0x02},
		Clock: LeaseClockSnapshot{
			WallTime: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
			BootID:   "boot-1",
			Uptime:   5 * time.Minute,
		},
		Payload: json.RawMessage(`{"ip":"198.51.100.10"}`),
	}
	encoded, err := EncodeLeaseRecord(record)
	if err != nil {
		t.Fatalf("EncodeLeaseRecord: %v", err)
	}

	decoded, err := DecodeLeaseRecord(encoded, "wan-isp1", LeaseProtocolDHCPv4)
	if err != nil {
		t.Fatalf("DecodeLeaseRecord: %v", err)
	}

	if decoded.InterfaceName != "enwan0" {
		t.Fatalf("InterfaceName = %q, want enwan0", decoded.InterfaceName)
	}

	if _, err := DecodeLeaseRecord(encoded, "wan-other", LeaseProtocolDHCPv4); !errors.Is(
		err,
		ErrLeaseIdentityMismatch,
	) {
		t.Fatalf("error = %v, want ErrLeaseIdentityMismatch", err)
	}

	corrupt := append(append([]byte(nil), encoded...), '\n', '{')
	if _, err := DecodeLeaseRecord(corrupt, "wan-isp1", LeaseProtocolDHCPv4); err == nil {
		t.Fatal("DecodeLeaseRecord accepted trailing JSON")
	}
}
