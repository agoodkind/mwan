package dhcp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	coredhcp "goodkind.io/mwan/core/dhcp"
)

const ipv4PrefixBits = 32

// Opener4 implements core/dhcp.DHCPv4Opener using
// github.com/insomniacslk/dhcp/dhcpv4/nclient4.
type Opener4 struct {
	Iface string
	Log   *slog.Logger
}

// NewOpener4 returns a core/dhcp.DHCPv4Opener bound to iface and log.
//
// Callstack: start > runtime > [backends/dhcp] > nclient4
//
// Called by:
//
//	Daemon runtime StartDHCPv4 wiring and netns tests.
//
// What it does:
//  1. Wraps Opener4.Open in a core/dhcp.DHCPv4Opener closure.
//
// Example:
//
//	Opening enwan0 creates a live nclient4 transport for DHCPv4 exchanges.
func NewOpener4(iface string, log *slog.Logger) coredhcp.DHCPv4Opener {
	opener := &Opener4{Iface: iface, Log: log}

	return func(
		unicast *coredhcp.LeaseInfo,
		timeout time.Duration,
		retries int,
	) (coredhcp.DHCPv4Transport, error) {
		return opener.Open(unicast, timeout, retries)
	}
}

// Open creates a Transport4 bound to o.Iface with
// optional unicast server targeting.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4 during acquisition, renewal,
//	and INIT-REBOOT verification.
//
// What it does:
//  1. Configures timeout, retry, and slog logger
//     options for nclient4.New.
//  2. Sets unicast client and server UDP addresses
//     when unicast is non-nil.
//
// Example:
//
//	During T1 renewal, Open targets the recorded
//	server IP over UDP port 67.
func (o *Opener4) Open(
	unicast *coredhcp.LeaseInfo,
	timeout time.Duration,
	retries int,
) (*Transport4, error) {
	baseLog := o.Log
	if baseLog == nil {
		baseLog = slog.Default()
	}

	options := []nclient4.ClientOpt{
		nclient4.WithTimeout(timeout),
		nclient4.WithRetry(retries),
		nclient4.WithLogger(newSlogDHCPLogger(baseLog)),
	}
	if unicast != nil {
		options = append(
			options,
			nclient4.WithUnicast(&net.UDPAddr{
				IP:   unicast.IP,
				Port: nclient4.ClientPort,
			}),
			nclient4.WithServerAddr(&net.UDPAddr{
				IP:   unicast.Server,
				Port: nclient4.ServerPort,
			}),
		)
	}

	client, err := nclient4.New(o.Iface, options...)
	if err != nil {
		slog.Warn("dhcpv4: open nclient4 failed", "iface", o.Iface, "err", err)

		return nil, fmt.Errorf("nclient4.New(%q): %w", o.Iface, err)
	}

	return &Transport4{client: client, lastOffer: nil}, nil
}

// Transport4 wraps an nclient4.Client to satisfy
// core/dhcp.DHCPv4Transport.
type Transport4 struct {
	client    *nclient4.Client
	lastOffer *dhcpv4.DHCPv4
}

// InterfaceAddr returns the MAC address bound to the
// underlying nclient4.Client socket.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4 origin verification checks.
//
// What it does:
//  1. Delegates directly to nclient4.InterfaceAddr.
//
// Example:
//
//	Client4 compares InterfaceAddr against the
//	saved lease MAC before sending REQUEST.
func (t *Transport4) InterfaceAddr() net.HardwareAddr {
	return t.client.InterfaceAddr()
}

// DiscoverOffer broadcasts DHCPDISCOVER and returns
// the decoded DHCPOFFER as a core/dhcp message.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4.acquire.
//
// What it does:
//  1. Calls nclient4.DiscoverOffer requesting
//     classless static routes first.
//  2. Converts the offer packet into DHCPv4Message.
//
// Example:
//
//	Returns the server IP and offered IPv4 address
//	for the subsequent REQUEST exchange.
func (t *Transport4) DiscoverOffer(
	ctx context.Context,
	clientID []byte,
) (coredhcp.DHCPv4Message, error) {
	offer, err := t.client.DiscoverOffer(ctx, requestModifiers(clientID)...)
	if err != nil {
		return coredhcp.DHCPv4Message{}, translateDHCPv4Err(err)
	}

	t.lastOffer = offer

	return decodeDHCPv4(offer), nil
}

// RequestFromOffer sends DHCPREQUEST for offer and
// returns the decoded ACK or NAK error.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4.acquire.
//
// What it does:
//  1. Rebuilds a minimal offer packet and calls
//     nclient4.RequestFromOffer.
//  2. Converts the ACK into DHCPv4Message or
//     translates NAK and timeout errors.
//
// Example:
//
//	A valid DHCPACK returns YourIP, mask, routes,
//	DNS servers, and lease timers.
func (t *Transport4) RequestFromOffer(
	ctx context.Context,
	offer coredhcp.DHCPv4Message,
	clientID []byte,
) (coredhcp.DHCPv4Message, error) {
	offerPacket := t.lastOffer
	t.lastOffer = nil
	if offerPacket == nil ||
		!offerPacket.YourIPAddr.Equal(offer.YourIP) ||
		!offerPacket.ServerIdentifier().Equal(offer.Server) {
		hwAddr := offer.HardwareAddr
		if len(hwAddr) == 0 {
			hwAddr = t.client.InterfaceAddr()
		}

		var err error
		offerPacket, err = dhcpv4.New(
			dhcpv4.WithHwAddr(hwAddr),
			dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer),
			dhcpv4.WithYourIP(offer.YourIP.To4()),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(offer.Server.To4())),
		)
		if err != nil {
			slog.WarnContext(ctx, "dhcpv4: build offer packet failed", "err", err)

			return coredhcp.DHCPv4Message{}, fmt.Errorf("build DHCP offer packet: %w", err)
		}
	}

	lease, err := t.client.RequestFromOffer(ctx, offerPacket, requestModifiers(clientID)...)
	if err != nil {
		return coredhcp.DHCPv4Message{}, translateDHCPv4Err(err)
	}

	return decodeDHCPv4(lease.ACK), nil
}

// Renew sends a unicast DHCPREQUEST to extend
// current before T2.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4.renewAttempt.
//
// What it does:
//  1. Encodes current as an ACK lease packet.
//  2. Calls nclient4.Renew and decodes the reply.
//
// Example:
//
//	A renewed ACK updates RenewAt, RebindAt, and
//	ExpiresAt inside Client4.
func (t *Transport4) Renew(
	ctx context.Context,
	current coredhcp.LeaseInfo,
	clientID []byte,
) (coredhcp.DHCPv4Message, error) {
	baseLease, err := leaseFromInfo(current, t.client.InterfaceAddr())
	if err != nil {
		return coredhcp.DHCPv4Message{}, err
	}

	renewed, err := t.client.Renew(ctx, baseLease, requestModifiers(clientID)...)
	if err != nil {
		return coredhcp.DHCPv4Message{}, translateDHCPv4Err(err)
	}

	return decodeDHCPv4(renewed.ACK), nil
}

// Rebind broadcasts a DHCPREQUEST to extend current
// after T2.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4.renewAttempt.
//
// What it does:
//  1. Builds a broadcast renewal request from
//     current and calls nclient4.SendAndRead.
//  2. Decodes ACK or returns DHCPv4NakError on NAK.
//
// Example:
//
//	Allows any reachable DHCPv4 server to extend
//	the active lease after T2 expires.
func (t *Transport4) Rebind(
	ctx context.Context,
	current coredhcp.LeaseInfo,
	clientID []byte,
) (coredhcp.DHCPv4Message, error) {
	baseLease, err := leaseFromInfo(current, t.client.InterfaceAddr())
	if err != nil {
		return coredhcp.DHCPv4Message{}, err
	}

	modifiers := append(
		[]dhcpv4.Modifier{dhcpv4.WithBroadcast(true)},
		requestModifiers(clientID)...,
	)
	request, err := dhcpv4.NewRenewFromAck(baseLease.ACK, modifiers...)
	if err != nil {
		slog.WarnContext(ctx, "dhcpv4: build rebinding request failed", "err", err)

		return coredhcp.DHCPv4Message{}, fmt.Errorf("build DHCP rebinding request: %w", err)
	}

	response, err := t.client.SendAndRead(
		ctx,
		nclient4.DefaultServers,
		request,
		nclient4.IsMessageType(dhcpv4.MessageTypeAck, dhcpv4.MessageTypeNak),
	)
	if err != nil {
		return coredhcp.DHCPv4Message{}, translateDHCPv4Err(err)
	}

	return decodeDHCPv4(response), nil
}

// SendRestartRequest broadcasts an INIT-REBOOT
// DHCPREQUEST asking to reuse requestedIP.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4.restartAttempt.
//
// What it does:
//  1. Encodes an INIT-REBOOT request with the
//     requested IPv4 address option.
//  2. Sends and reads ACK or NAK via nclient4.
//
// Example:
//
//	After daemon restart, confirms a saved address
//	with the upstream server before fallback DORA.
func (t *Transport4) SendRestartRequest(
	ctx context.Context,
	requestedIP net.IP,
	clientID []byte,
) (coredhcp.DHCPv4Message, error) {
	request, err := dhcpv4.New(
		dhcpv4.WithHwAddr(t.client.InterfaceAddr()),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithBroadcast(true),
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainName,
			dhcpv4.OptionDomainNameServer,
		),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(requestedIP.To4())),
	)
	if err != nil {
		slog.WarnContext(ctx, "dhcpv4: build restart request failed", "err", err)

		return coredhcp.DHCPv4Message{}, fmt.Errorf("new DHCP restart request: %w", err)
	}

	for _, modifier := range requestModifiers(clientID) {
		modifier(request)
	}

	response, err := t.client.SendAndRead(
		ctx,
		nclient4.DefaultServers,
		request,
		nclient4.IsMessageType(dhcpv4.MessageTypeAck, dhcpv4.MessageTypeNak),
	)
	if err != nil {
		return coredhcp.DHCPv4Message{}, translateDHCPv4Err(err)
	}

	return decodeDHCPv4(response), nil
}

// Close closes the underlying nclient4.Client.
//
// Callstack: dhcp > [backends/dhcp] > nclient4
//
// Called by:
//
//	core/dhcp.Client4 deferred cleanup.
//
// What it does:
//  1. Delegates directly to nclient4.Close.
//
// Example:
//
//	Releases the raw UDP socket after each DHCPv4
//	exchange completes.
func (t *Transport4) Close() error {
	if err := t.client.Close(); err != nil {
		slog.Warn("dhcpv4: close transport failed", "err", err)

		return fmt.Errorf("close DHCPv4 transport: %w", err)
	}

	return nil
}

func translateDHCPv4Err(err error) error {
	if errors.Is(err, nclient4.ErrNoResponse) {
		return coredhcp.ErrDHCPv4NoResponse
	}

	if nakErr, ok := errors.AsType[*nclient4.ErrNak](err); ok {
		if nakErr.Nak != nil {
			return &coredhcp.DHCPv4NakError{
				Server: nakErr.Nak.ServerIdentifier(),
				YourIP: nakErr.Nak.YourIPAddr,
			}
		}

		return &coredhcp.DHCPv4NakError{
			Server: nil,
			YourIP: nil,
		}
	}

	return err
}

func decodeDHCPv4(packet *dhcpv4.DHCPv4) coredhcp.DHCPv4Message {
	if packet == nil {
		var empty coredhcp.DHCPv4Message

		return empty
	}

	msg := coredhcp.DHCPv4Message{
		Type:              mapDHCPv4Type(packet.MessageType()),
		HardwareAddr:      append(net.HardwareAddr(nil), packet.ClientHWAddr...),
		YourIP:            append(net.IP(nil), packet.YourIPAddr...),
		SubnetMask:        append(net.IPMask(nil), packet.SubnetMask()...),
		Gateway:           nil,
		Routes:            nil,
		HasClasslessRoute: false,
		ClasslessRouteErr: nil,
		Server:            append(net.IP(nil), packet.ServerIdentifier()...),
		DNS:               packet.DNS(),
		LeaseTime:         packet.IPAddressLeaseTime(0),
		RenewalTime:       packet.IPAddressRenewalTime(0),
		RebindingTime:     packet.IPAddressRebindingTime(0),
	}
	if routers := packet.Router(); len(routers) > 0 {
		msg.Gateway = append(net.IP(nil), routers[0]...)
	}

	if packet.Options.Has(dhcpv4.OptionClasslessStaticRoute) {
		msg.HasClasslessRoute = true
		msg.Routes, msg.ClasslessRouteErr = decodeClasslessRoutes(
			packet.Options.Get(dhcpv4.OptionClasslessStaticRoute),
		)
	}

	return msg
}

func decodeClasslessRoutes(data []byte) ([]coredhcp.LeaseRoute, error) {
	if len(data) == 0 {
		return nil, coredhcp.ErrEmptyDHCPClasslessRoute
	}

	var parsed dhcpv4.Routes
	if err := parsed.FromBytes(data); err != nil {
		slog.Warn("dhcpv4: invalid classless route option", "err", err)

		return nil, fmt.Errorf("invalid classless route option: %w", err)
	}

	routes := make([]coredhcp.LeaseRoute, 0, len(parsed))
	for _, route := range parsed {
		routes = append(
			routes,
			coredhcp.LeaseRoute{
				Destination: &net.IPNet{
					IP:   route.Dest.IP.Mask(route.Dest.Mask),
					Mask: append(net.IPMask(nil), route.Dest.Mask...),
				},
				Gateway: append(net.IP(nil), route.Router...),
			},
		)
	}

	return routes, nil
}

func mapDHCPv4Type(msgType dhcpv4.MessageType) coredhcp.DHCPv4MessageType {
	switch msgType {
	case dhcpv4.MessageTypeDiscover:
		return coredhcp.DHCPv4MessageDiscover
	case dhcpv4.MessageTypeOffer:
		return coredhcp.DHCPv4MessageOffer
	case dhcpv4.MessageTypeRequest:
		return coredhcp.DHCPv4MessageRequest
	case dhcpv4.MessageTypeAck:
		return coredhcp.DHCPv4MessageAck
	case dhcpv4.MessageTypeNak:
		return coredhcp.DHCPv4MessageNak
	case dhcpv4.MessageTypeNone,
		dhcpv4.MessageTypeDecline,
		dhcpv4.MessageTypeRelease,
		dhcpv4.MessageTypeInform:
		return coredhcp.DHCPv4MessageUnknown
	default:
		return coredhcp.DHCPv4MessageUnknown
	}
}

func leaseFromInfo(
	current coredhcp.LeaseInfo,
	fallbackMAC net.HardwareAddr,
) (*nclient4.Lease, error) {
	hwAddr := current.LinkHardwareAddr
	if len(hwAddr) == 0 {
		hwAddr = fallbackMAC
	}

	leaseTime := current.LeaseTime
	if leaseTime <= 0 && !current.ExpiresAt.IsZero() && !current.AcquiredAt.IsZero() {
		leaseTime = current.ExpiresAt.Sub(current.AcquiredAt)
	}

	modifiers := []dhcpv4.Modifier{
		dhcpv4.WithHwAddr(hwAddr),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
		dhcpv4.WithYourIP(current.IP.To4()),
		dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(leaseTime)),
	}
	if current.PrefixLen > 0 && current.PrefixLen <= ipv4PrefixBits {
		modifiers = append(
			modifiers,
			dhcpv4.WithOption(
				dhcpv4.OptSubnetMask(net.CIDRMask(current.PrefixLen, ipv4PrefixBits)),
			),
		)
	}

	if server := current.Server.To4(); server != nil {
		modifiers = append(modifiers, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)))
	}

	if gateway := current.Gateway.To4(); gateway != nil {
		modifiers = append(modifiers, dhcpv4.WithOption(dhcpv4.OptRouter(gateway)))
	}

	ack, err := dhcpv4.New(modifiers...)
	if err != nil {
		slog.Warn("dhcpv4: build ACK from lease failed", "err", err)

		return nil, fmt.Errorf("build DHCP ACK from lease: %w", err)
	}

	return &nclient4.Lease{Offer: ack, ACK: ack, CreationTime: current.AcquiredAt}, nil
}

func requestModifiers(clientID []byte) []dhcpv4.Modifier {
	modifiers := []dhcpv4.Modifier{requestClasslessRouteFirst}
	if len(clientID) > 0 {
		modifiers = append(modifiers, dhcpv4.WithOption(dhcpv4.OptClientIdentifier(clientID)))
	}

	return modifiers
}

func requestClasslessRouteFirst(packet *dhcpv4.DHCPv4) {
	requested := dhcpv4.OptionCodeList{dhcpv4.OptionClasslessStaticRoute}
	requested.Add(dhcpv4.OptionDomainNameServer)

	for _, code := range packet.ParameterRequestList() {
		requested.Add(code)
	}

	packet.UpdateOption(dhcpv4.OptParameterRequestList(requested...))
}

type slogDHCPWriter struct{ base *slog.Logger }

// Write forwards raw nclient4 log lines to slog at
// DEBUG level.
//
// Callstack: nclient4 > [backends/dhcp] > slog
//
// Called by:
//
//	Standard library log.Logger inside slogDHCPLogger.
//
// What it does:
//  1. Trims whitespace and emits a DEBUG record.
//
// Example:
//
//	Logs "dhcp: sending DHCPDISCOVER" at DEBUG level.
func (w slogDHCPWriter) Write(data []byte) (int, error) {
	w.base.Debug("dhcp: " + strings.TrimSpace(string(data)))

	return len(data), nil
}

type slogDHCPLogger struct {
	*log.Logger

	base *slog.Logger
}

func newSlogDHCPLogger(base *slog.Logger) slogDHCPLogger {
	return slogDHCPLogger{
		Logger: log.New(slogDHCPWriter{base: base}, "", 0),
		base:   base,
	}
}

// PrintMessage logs structured DHCPv4 packet
// metadata at DEBUG level.
//
// Callstack: nclient4 > [backends/dhcp] > slog
//
// Called by:
//
//	nclient4 send and receive hooks.
//
// What it does:
//  1. Logs direction, message type, yiaddr, and
//     server identifier without mutating message.
//
// Example:
//
//	Records an incoming ACK offering 198.51.100.10.
func (l slogDHCPLogger) PrintMessage(prefix string, message *dhcpv4.DHCPv4) {
	l.base.Debug(
		"dhcp: packet",
		"dir",
		prefix,
		"type",
		message.MessageType().String(),
		"yiaddr",
		message.YourIPAddr.String(),
		"server",
		message.ServerIdentifier(),
	)
}
