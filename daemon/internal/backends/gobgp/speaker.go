// Package gobgp implements core/bgp.BGPSpeaker with an
// embedded github.com/osrg/gobgp/v4 server.
package gobgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"

	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgpsession"
)

const (
	communityASNShift  = 16
	communityValueMask = 0xffff
)

var (
	errServerNotStarted  = errors.New("gobgp server is not started")
	errServerPanic       = errors.New("gobgp server panic")
	errUnsupportedFamily = errors.New("unsupported BGP address family")
)

// Speaker wraps an embedded GoBGP server behind core/bgp.BGPSpeaker.
type Speaker struct {
	log *slog.Logger

	mu     sync.Mutex
	server *server.BgpServer
}

// NewSpeaker constructs a stopped GoBGP-backed BGPSpeaker.
//
// The daemon runtime calls NewSpeaker before calling Start to configure
// ASN, router ID, and peers.
//
// Example:
//
//	Passing a nil logger defaults to slog.Default and returns a Speaker
//	ready to start.
func NewSpeaker(log *slog.Logger) *Speaker {
	if log == nil {
		log = slog.Default()
	}

	return &Speaker{
		log:    log,
		mu:     sync.Mutex{},
		server: nil,
	}
}

// Start launches the embedded GoBGP server and calls StartBgp
// with RFC 4724 graceful restart options from cfg.
//
// Calling Start on an already-started Speaker is a no-op returning nil.
//
// Example:
//
//	When GoBGP accepts the global configuration, Start stores the active
//	server handle and returns nil.
func (s *Speaker) Start(ctx context.Context, cfg bgp.SpeakerGlobalConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.server != nil {
		return nil
	}

	level := new(slog.LevelVar)
	level.Set(slog.LevelInfo)
	srv := server.NewBgpServer(server.LoggerOption(s.log, level))
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.log.ErrorContext(
					ctx,
					"gobgp server panic",
					"error",
					fmt.Errorf("%w: %v", errServerPanic, recovered),
				)
			}
		}()
		srv.Serve()
	}()

	global := &apipb.Global{
		Asn:          cfg.ASN,
		RouterId:     cfg.RouterID,
		ListenPort:   cfg.ListenPort,
		BindToDevice: cfg.BindToDevice,
	}
	if cfg.GracefulRestart.Enabled {
		global.GracefulRestart = &apipb.GracefulRestart{
			Enabled:             true,
			RestartTime:         cfg.GracefulRestart.RestartTime,
			DeferralTime:        cfg.GracefulRestart.RestartTime,
			NotificationEnabled: cfg.GracefulRestart.NotificationEnabled,
		}
	}

	if err := srv.StartBgp(ctx, &apipb.StartBgpRequest{Global: global}); err != nil {
		srv.Stop()

		return fmt.Errorf("start gobgp: %w", err)
	}

	s.server = srv

	return nil
}

// Stop shuts down the embedded GoBGP server. When
// allowGracefulRestart is true, StopBgp leaves peer routes
// preserved without sending a NOTIFICATION.
//
// The daemon calls Stop during shutdown and reload so active BGP sessions
// either terminate cleanly or retain forwarding routes across restart.
//
// Example:
//
//	When allowGracefulRestart is true, Stop retains peer routes
//	without sending a NOTIFICATION and returns nil on success.
func (s *Speaker) Stop(ctx context.Context, allowGracefulRestart bool) error {
	ctx = context.WithoutCancel(ctx)
	s.mu.Lock()
	srv := s.server
	s.server = nil
	s.mu.Unlock()

	if srv == nil {
		return nil
	}

	if allowGracefulRestart {
		if err := srv.StopBgp(ctx, &apipb.StopBgpRequest{AllowGracefulRestart: true}); err != nil {
			s.log.WarnContext(ctx, "stop gobgp retaining routes failed", "err", err)

			return fmt.Errorf("stop gobgp retaining routes: %w", err)
		}

		return nil
	}

	srv.Stop()

	return nil
}

// AddPeer registers a static peer with the GoBGP server.
//
// The BGP speaker calls AddPeer for each configured neighbor after Start
// succeeds.
//
// Example:
//
//	Adding neighbor 192.0.2.1 returns nil when GoBGP accepts the peer
//	configuration or a wrapped error when the server is stopped.
func (s *Speaker) AddPeer(ctx context.Context, peer bgp.PeerConfig) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	pbPeer, err := buildPBPeer(peer)
	if err != nil {
		return err
	}

	if err := srv.AddPeer(ctx, &apipb.AddPeerRequest{Peer: pbPeer}); err != nil {
		s.log.WarnContext(ctx, "gobgp add peer failed", "peer", peer.Address, "err", err)

		return fmt.Errorf("add peer %s: %w", peer.Address, err)
	}

	return nil
}

// UpdatePeer modifies an existing peer on the GoBGP server.
//
// The BGP speaker invokes UpdatePeer when dynamic timers or BFD settings
// change on a configured neighbor without tearing down the session.
//
// Example:
//
//	Updating neighbor 192.0.2.1 applies new BFD intervals and returns nil
//	when GoBGP accepts the change.
func (s *Speaker) UpdatePeer(ctx context.Context, peer bgp.PeerConfig) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	pbPeer, err := buildPBPeer(peer)
	if err != nil {
		return err
	}

	if _, err := srv.UpdatePeer(ctx, &apipb.UpdatePeerRequest{Peer: pbPeer}); err != nil {
		s.log.WarnContext(ctx, "gobgp update peer failed", "peer", peer.Address, "err", err)

		return fmt.Errorf("update peer %s: %w", peer.Address, err)
	}

	return nil
}

// DeletePeer removes a peer from the GoBGP server.
//
// The BGP speaker calls DeletePeer when a neighbor is removed during reload.
//
// Example:
//
//	Deleting neighbor 192.0.2.1 returns nil once GoBGP removes the peer.
func (s *Speaker) DeletePeer(ctx context.Context, address string) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	if err := srv.DeletePeer(ctx, &apipb.DeletePeerRequest{Address: address}); err != nil {
		s.log.WarnContext(ctx, "gobgp delete peer failed", "peer", address, "err", err)

		return fmt.Errorf("delete peer %s: %w", address, err)
	}

	return nil
}

// ListPeers returns normalized states for all GoBGP peers.
//
// The BGP speaker calls ListPeers to populate API status responses and BFD
// alert checks.
//
// Example:
//
//	Listing peers on a started server returns one PeerState per configured
//	neighbor.
func (s *Speaker) ListPeers(ctx context.Context) ([]bgp.PeerState, error) {
	srv, err := s.activeServer()
	if err != nil {
		return nil, err
	}

	var peers []bgp.PeerState
	err = srv.ListPeer(
		ctx,
		&apipb.ListPeerRequest{},
		func(peer *apipb.Peer) {
			if peer == nil || peer.GetConf() == nil {
				return
			}

			state := bgp.PeerState{
				Address:       peer.GetConf().GetNeighborAddress(),
				AFI:           "",
				State:         "",
				Established:   false,
				UpSince:       0,
				BFDConfigured: false,
				BFDState:      "",
				IPv6GRCapable: false,
			}
			if peer.GetState() != nil {
				state.State = strings.TrimPrefix(
					peer.GetState().GetSessionState().String(),
					"SESSION_STATE_",
				)
				state.Established = peer.GetState().GetSessionState() ==
					apipb.PeerState_SESSION_STATE_ESTABLISHED
				state.IPv6GRCapable = peerAfiSafiIPv6GR(peer.GetAfiSafis())
			}

			if peer.GetTimers() != nil && peer.GetTimers().GetState() != nil &&
				peer.GetTimers().GetState().GetUptime() != nil {
				state.UpSince = peer.GetTimers().GetState().GetUptime().GetSeconds()
			}

			if peer.GetBfd().GetEnabled() {
				state.BFDConfigured = true
				state.BFDState = bgp.FormatBFDState(
					peer.GetState().GetBfdState().GetSessionState().String(),
				)
			}

			state.AFI = peerAFI(peer.GetAfiSafis())
			peers = append(peers, state)
		},
	)
	if err != nil {
		s.log.WarnContext(ctx, "gobgp list peers failed", "err", err)

		return nil, fmt.Errorf("list peers: %w", err)
	}

	return peers, nil
}

// AddPeerGroup registers a dynamic neighbor peer group.
//
// The BGP speaker calls AddPeerGroup before binding dynamic neighbor prefixes.
//
// Example:
//
//	Adding group "lan-v6" returns nil when GoBGP accepts the group config.
func (s *Speaker) AddPeerGroup(ctx context.Context, group bgp.PeerGroupConfig) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	pbGroup, err := buildPBPeerGroup(group)
	if err != nil {
		return err
	}

	if err := srv.AddPeerGroup(ctx, &apipb.AddPeerGroupRequest{PeerGroup: pbGroup}); err != nil {
		s.log.WarnContext(ctx, "gobgp add peer group failed", "group", group.Name, "err", err)

		return fmt.Errorf("add peer group %s: %w", group.Name, err)
	}

	return nil
}

// UpdatePeerGroup modifies an existing dynamic neighbor peer group.
//
// The BGP speaker calls UpdatePeerGroup when group timers or BFD settings
// change on reload.
//
// Example:
//
//	Updating group "lan-v6" returns nil when GoBGP applies the new config.
func (s *Speaker) UpdatePeerGroup(ctx context.Context, group bgp.PeerGroupConfig) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	pbGroup, err := buildPBPeerGroup(group)
	if err != nil {
		return err
	}

	if _, err := srv.UpdatePeerGroup(
		ctx,
		&apipb.UpdatePeerGroupRequest{PeerGroup: pbGroup},
	); err != nil {
		s.log.WarnContext(ctx, "gobgp update peer group failed", "group", group.Name, "err", err)

		return fmt.Errorf("update peer group %s: %w", group.Name, err)
	}

	return nil
}

// DeletePeerGroup removes a dynamic neighbor peer group.
//
// The BGP speaker calls DeletePeerGroup when a group is removed on reload.
//
// Example:
//
//	Deleting group "lan-v6" returns nil once GoBGP drops the peer group.
func (s *Speaker) DeletePeerGroup(ctx context.Context, name string) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	if err := srv.DeletePeerGroup(ctx, &apipb.DeletePeerGroupRequest{Name: name}); err != nil {
		s.log.WarnContext(ctx, "gobgp delete peer group failed", "group", name, "err", err)

		return fmt.Errorf("delete peer group %s: %w", name, err)
	}

	return nil
}

// AddDynamicNeighbor binds a dynamic neighbor prefix to group.
//
// The BGP speaker calls AddDynamicNeighbor for each configured dynamic prefix.
//
// Example:
//
//	Binding 192.0.2.0/24 to group "lan" returns nil when GoBGP accepts it.
func (s *Speaker) AddDynamicNeighbor(
	ctx context.Context,
	prefix netip.Prefix,
	group string,
) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	req := &apipb.AddDynamicNeighborRequest{
		DynamicNeighbor: &apipb.DynamicNeighbor{
			Prefix:    prefix.String(),
			PeerGroup: group,
		},
	}
	if err := srv.AddDynamicNeighbor(ctx, req); err != nil {
		s.log.WarnContext(ctx, "gobgp add dynamic neighbor failed", "prefix", prefix, "err", err)

		return fmt.Errorf("add dynamic neighbor %s: %w", prefix, err)
	}

	return nil
}

// DeleteDynamicNeighbor removes a dynamic neighbor prefix.
//
// The BGP speaker calls DeleteDynamicNeighbor when a prefix is removed.
//
// Example:
//
//	Deleting 192.0.2.0/24 from group "lan" returns nil once GoBGP drops it.
func (s *Speaker) DeleteDynamicNeighbor(
	ctx context.Context,
	prefix netip.Prefix,
	group string,
) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	req := &apipb.DeleteDynamicNeighborRequest{
		Prefix:    prefix.String(),
		PeerGroup: group,
	}
	if err := srv.DeleteDynamicNeighbor(ctx, req); err != nil {
		s.log.WarnContext(ctx, "gobgp delete dynamic neighbor failed", "prefix", prefix, "err", err)

		return fmt.Errorf("delete dynamic neighbor %s: %w", prefix, err)
	}

	return nil
}

// AddPath announces a route path into GoBGP's global RIB.
//
// The BGP speaker calls AddPath when forwarding becomes healthy.
//
// Example:
//
//	Announcing 0.0.0.0/0 returns nil once GoBGP adds the path to its RIB.
func (s *Speaker) AddPath(path bgp.RoutePath) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	utilPath, err := toAPIUtilPath(path)
	if err != nil {
		return err
	}

	if _, err := srv.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{utilPath}}); err != nil {
		s.log.Warn("gobgp add path failed", "prefix", path.Prefix, "err", err)

		return fmt.Errorf("add path %s: %w", path.Prefix, err)
	}

	return nil
}

// DeletePath withdraws a route path from GoBGP's global RIB.
//
// The BGP speaker calls DeletePath when forwarding becomes unhealthy.
//
// Example:
//
//	Withdrawing 0.0.0.0/0 returns nil once GoBGP removes the path.
func (s *Speaker) DeletePath(path bgp.RoutePath) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	path.Withdrawal = true
	utilPath, err := toAPIUtilPath(path)
	if err != nil {
		return err
	}

	if err := srv.DeletePath(apiutil.DeletePathRequest{
		Paths: []*apiutil.Path{utilPath},
	}); err != nil {
		s.log.Warn("gobgp delete path failed", "prefix", path.Prefix, "err", err)

		return fmt.Errorf("delete path %s: %w", path.Prefix, err)
	}

	return nil
}

// ListPaths returns global RIB paths for family.
//
// The BGP speaker calls ListPaths when reconciling active announcements.
//
// Example:
//
//	Listing IPv4 unicast paths returns all announced routes in the RIB.
func (s *Speaker) ListPaths(family bgp.RouteFamily) ([]bgp.RoutePath, error) {
	srv, err := s.activeServer()
	if err != nil {
		return nil, err
	}

	pktFamily, err := toPacketFamily(family)
	if err != nil {
		return nil, err
	}

	var out []bgp.RoutePath
	err = srv.ListPath(
		apiutil.ListPathRequest{
			TableType: apipb.TableType_TABLE_TYPE_GLOBAL,
			Family:    pktFamily,
		},
		func(_ bgppkt.NLRI, paths []*apiutil.Path) {
			for _, path := range paths {
				if converted, ok := fromAPIUtilPath(path); ok {
					out = append(out, converted)
				}
			}
		},
	)
	if err != nil {
		s.log.Warn("gobgp list paths failed", "family", family, "err", err)

		return nil, fmt.Errorf("list paths: %w", err)
	}

	return out, nil
}

// Watch subscribes handlers to GoBGP peer, best-path, and
// End-of-RIB events until ctx is canceled.
//
// The BGP speaker runs Watch in a background goroutine to react to peer
// transitions and learned routes.
//
// Example:
//
//	Canceling ctx ends the subscription and returns nil.
func (s *Speaker) Watch(
	ctx context.Context,
	handlers bgp.WatchHandlers,
	opts bgp.WatchOptions,
) error {
	srv, err := s.activeServer()
	if err != nil {
		return err
	}

	var watchOpts []server.WatchOption
	if opts.Peer {
		watchOpts = append(watchOpts, server.WatchPeer())
	}

	if opts.BestPath {
		watchOpts = append(watchOpts, server.WatchBestPath(true))
	}

	if opts.EndOfRIB {
		watchOpts = append(watchOpts, server.WatchEor(false))
	}

	callbacks := server.WatchEventMessageCallbacks{
		OnPeerUpdate: func(event *apiutil.WatchEventMessage_PeerEvent, timestamp time.Time) {
			if handlers.OnPeerUpdate == nil || event == nil ||
				event.Type != apiutil.PEER_EVENT_STATE {
				return
			}

			fsm := event.Peer.State.SessionState
			handlers.OnPeerUpdate(bgp.PeerEvent{
				Address:       event.Peer.State.NeighborAddress.String(),
				FSMState:      fsm.String(),
				Established:   fsm == bgppkt.BGP_FSM_ESTABLISHED,
				IPv6GRCapable: packetCapsSupportIPv6GR(event.Peer.State.RemoteCap),
				Timestamp:     timestamp,
			})
		},
		OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
			if handlers.OnBestPath == nil || len(paths) == 0 {
				return
			}

			converted := make([]bgp.RoutePath, 0, len(paths))
			for _, path := range paths {
				if rp, ok := fromAPIUtilPath(path); ok {
					converted = append(converted, rp)
				}
			}

			if len(converted) > 0 {
				handlers.OnBestPath(converted)
			}
		},
		OnPathEor: func(path *apiutil.Path, _ time.Time) {
			if handlers.OnEndOfRIB == nil || path == nil {
				return
			}

			handlers.OnEndOfRIB(fromPacketFamily(path.Family))
		},
	}

	if err := srv.WatchEvent(ctx, callbacks, watchOpts...); err != nil {
		s.log.WarnContext(ctx, "gobgp watch events failed", "err", err)

		return fmt.Errorf("watch gobgp events: %w", err)
	}

	return nil
}

func (s *Speaker) activeServer() (*server.BgpServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server == nil {
		return nil, errServerNotStarted
	}

	return s.server, nil
}

func buildPBPeer(cfg bgp.PeerConfig) (*apipb.Peer, error) {
	afiSafis, err := buildAfiSafis(cfg.Families, cfg.GracefulRestart)
	if err != nil {
		return nil, err
	}

	transport := &apipb.Transport{
		RemotePort:    cfg.RemotePort,
		BindInterface: cfg.BindInterface,
	}
	if cfg.LocalAddress.IsValid() {
		transport.LocalAddress = cfg.LocalAddress.String()
	}

	peer := &apipb.Peer{
		Conf: &apipb.PeerConf{
			NeighborAddress: cfg.Address,
			PeerAsn:         cfg.PeerASN,
			PeerGroup:       cfg.PeerGroup,
		},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				ConnectRetry:      uint64(cfg.ConnectRetrySeconds),
				KeepaliveInterval: uint64(cfg.KeepaliveSeconds),
				HoldTime:          uint64(cfg.HoldSeconds),
			},
		},
		Transport: transport,
		AfiSafis:  afiSafis,
	}
	if cfg.BFD != nil && cfg.BFD.Enabled {
		peer.Bfd = &apipb.BfdPeerConfig{
			Enabled:                  true,
			Port:                     cfg.BFD.Port,
			Multihop:                 cfg.BFD.Multihop,
			DesiredMinimumTxInterval: cfg.BFD.MinTxMicros,
			RequiredMinimumReceive:   cfg.BFD.MinRxMicros,
			DetectionMultiplier:      cfg.BFD.DetectionMultiplier,
		}
	}

	if cfg.MultihopTTL > 0 {
		peer.EbgpMultihop = &apipb.EbgpMultihop{
			Enabled:     true,
			MultihopTtl: uint32(cfg.MultihopTTL),
		}
	}

	if cfg.GracefulRestart {
		peer.GracefulRestart = &apipb.GracefulRestart{
			Enabled:         true,
			RestartTime:     cfg.RestartTime,
			DeferralTime:    cfg.RestartTime,
			LocalRestarting: cfg.LocalRestarting,
		}
	}

	return peer, nil
}

func buildPBPeerGroup(cfg bgp.PeerGroupConfig) (*apipb.PeerGroup, error) {
	afiSafis, err := buildAfiSafis(cfg.Families, cfg.GracefulRestart)
	if err != nil {
		return nil, err
	}

	group := &apipb.PeerGroup{
		Conf: &apipb.PeerGroupConf{
			PeerGroupName: cfg.Name,
			PeerAsn:       cfg.PeerASN,
		},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				KeepaliveInterval: uint64(cfg.KeepaliveSeconds),
				HoldTime:          uint64(cfg.HoldSeconds),
			},
		},
		Transport: &apipb.Transport{BindInterface: cfg.BindInterface},
		AfiSafis:  afiSafis,
	}
	if cfg.BFD != nil && cfg.BFD.Enabled {
		group.Bfd = &apipb.BfdPeerConfig{
			Enabled:                  true,
			Port:                     cfg.BFD.Port,
			Multihop:                 cfg.BFD.Multihop,
			DesiredMinimumTxInterval: cfg.BFD.MinTxMicros,
			RequiredMinimumReceive:   cfg.BFD.MinRxMicros,
			DetectionMultiplier:      cfg.BFD.DetectionMultiplier,
		}
	}

	if cfg.GracefulRestart {
		group.GracefulRestart = &apipb.GracefulRestart{
			Enabled:         true,
			RestartTime:     cfg.RestartTime,
			DeferralTime:    cfg.RestartTime,
			LocalRestarting: cfg.LocalRestarting,
		}
	}

	return group, nil
}

func buildAfiSafis(families []bgp.RouteFamily, gracefulRestart bool) ([]*apipb.AfiSafi, error) {
	out := make([]*apipb.AfiSafi, 0, len(families))
	for _, family := range families {
		pbFamily, err := toPBFamily(family)
		if err != nil {
			return nil, err
		}

		afiSafi := &apipb.AfiSafi{
			Config: &apipb.AfiSafiConfig{Family: pbFamily, Enabled: true},
		}
		if gracefulRestart {
			afiSafi.MpGracefulRestart = &apipb.MpGracefulRestart{
				Config: &apipb.MpGracefulRestartConfig{Enabled: true},
			}
		}

		out = append(out, afiSafi)
	}

	return out, nil
}

func toPBFamily(family bgp.RouteFamily) (*apipb.Family, error) {
	switch family {
	case bgp.RouteFamilyIPv4Unicast:
		return &apipb.Family{Afi: apipb.Family_AFI_IP, Safi: apipb.Family_SAFI_UNICAST}, nil
	case bgp.RouteFamilyIPv6Unicast:
		return &apipb.Family{Afi: apipb.Family_AFI_IP6, Safi: apipb.Family_SAFI_UNICAST}, nil
	case bgp.RouteFamilyUnknown:
		slog.Warn("unsupported BGP route family for protobuf conversion", "family", family)

		return nil, fmt.Errorf("%w: %d", errUnsupportedFamily, family)
	default:
		slog.Warn("unsupported BGP route family for protobuf conversion", "family", family)

		return nil, fmt.Errorf("%w: %d", errUnsupportedFamily, family)
	}
}

func toPacketFamily(family bgp.RouteFamily) (bgppkt.Family, error) {
	switch family {
	case bgp.RouteFamilyIPv4Unicast:
		return bgppkt.RF_IPv4_UC, nil
	case bgp.RouteFamilyIPv6Unicast:
		return bgppkt.RF_IPv6_UC, nil
	case bgp.RouteFamilyUnknown:
		slog.Warn("unsupported BGP route family for packet conversion", "family", family)

		return 0, fmt.Errorf("%w: %d", errUnsupportedFamily, family)
	default:
		slog.Warn("unsupported BGP route family for packet conversion", "family", family)

		return 0, fmt.Errorf("%w: %d", errUnsupportedFamily, family)
	}
}

func fromPacketFamily(family bgppkt.Family) bgp.RouteFamily {
	if family == bgppkt.RF_IPv4_UC {
		return bgp.RouteFamilyIPv4Unicast
	}

	if family == bgppkt.RF_IPv6_UC {
		return bgp.RouteFamilyIPv6Unicast
	}

	return bgp.RouteFamilyUnknown
}

func toAPIUtilPath(path bgp.RoutePath) (*apiutil.Path, error) {
	pktFamily, err := toPacketFamily(path.Family)
	if err != nil {
		return nil, err
	}

	nlri, err := bgppkt.NewIPAddrPrefix(path.Prefix)
	if err != nil {
		slog.Warn("gobgp build NLRI failed", "prefix", path.Prefix, "err", err)

		return nil, fmt.Errorf("build NLRI for %s: %w", path.Prefix, err)
	}

	if path.Withdrawal {
		return &apiutil.Path{Family: pktFamily, Nlri: nlri, Withdrawal: true}, nil
	}

	attrs := []bgppkt.PathAttributeInterface{
		bgppkt.NewPathAttributeOrigin(bgppkt.BGP_ORIGIN_ATTR_TYPE_IGP),
	}
	if pktFamily == bgppkt.RF_IPv6_UC && path.NextHop.IsValid() {
		mpReach, err := bgppkt.NewPathAttributeMpReachNLRI(
			pktFamily,
			[]bgppkt.PathNLRI{{NLRI: nlri}},
			path.NextHop,
		)
		if err != nil {
			slog.Warn("gobgp build MP_REACH_NLRI failed", "prefix", path.Prefix, "err", err)

			return nil, fmt.Errorf("build MP_REACH_NLRI for %s: %w", path.Prefix, err)
		}

		attrs = append(attrs, mpReach)
	} else if pktFamily == bgppkt.RF_IPv4_UC && path.NextHop.IsValid() {
		nextHopAttr, err := bgppkt.NewPathAttributeNextHop(path.NextHop)
		if err != nil {
			slog.Warn("gobgp build NEXT_HOP failed", "prefix", path.Prefix, "err", err)

			return nil, fmt.Errorf("build NEXT_HOP for %s: %w", path.Prefix, err)
		}

		attrs = append(attrs, nextHopAttr)
	}

	if path.PrependCount > 0 && path.PrependASN > 0 {
		prepended := make([]uint32, path.PrependCount)
		for i := range prepended {
			prepended[i] = path.PrependASN
		}

		segment := bgppkt.NewAs4PathParam(bgppkt.BGP_ASPATH_ATTR_TYPE_SEQ, prepended)
		attrs = append(attrs, bgppkt.NewPathAttributeAsPath([]bgppkt.AsPathParamInterface{segment}))
	}

	if path.MED != nil {
		attrs = append(attrs, bgppkt.NewPathAttributeMultiExitDisc(*path.MED))
	}

	if path.LocalPreference != nil {
		attrs = append(attrs, bgppkt.NewPathAttributeLocalPref(*path.LocalPreference))
	}

	if len(path.Communities) > 0 {
		encoded := make([]uint32, 0, len(path.Communities))
		for _, community := range path.Communities {
			encoded = append(encoded, bgp.EncodeCommunity(community))
		}

		attrs = append(attrs, bgppkt.NewPathAttributeCommunities(encoded))
	}

	if len(path.LargeCommunities) > 0 {
		encoded := make([]*bgppkt.LargeCommunity, 0, len(path.LargeCommunities))
		for _, community := range path.LargeCommunities {
			encoded = append(
				encoded,
				bgppkt.NewLargeCommunity(
					community.GlobalAdmin,
					community.LocalData1,
					community.LocalData2,
				),
			)
		}

		attrs = append(attrs, bgppkt.NewPathAttributeLargeCommunities(encoded))
	}

	return &apiutil.Path{Family: pktFamily, Nlri: nlri, Attrs: attrs}, nil
}

func fromAPIUtilPath(path *apiutil.Path) (bgp.RoutePath, bool) {
	if path == nil || path.Nlri == nil {
		return emptyRoutePath(), false
	}

	prefix, err := netip.ParsePrefix(path.Nlri.String())
	if err != nil {
		return emptyRoutePath(), false
	}

	out := bgp.RoutePath{
		Family:           fromPacketFamily(path.Family),
		Prefix:           prefix.Masked(),
		NextHop:          netip.Addr{},
		PeerAddress:      path.PeerAddress,
		Best:             path.Best,
		Stale:            path.Stale,
		Withdrawal:       path.Withdrawal,
		PrependASN:       0,
		PrependCount:     0,
		MED:              nil,
		LocalPreference:  nil,
		Communities:      nil,
		LargeCommunities: nil,
	}
	for _, attr := range path.Attrs {
		switch typed := attr.(type) {
		case *bgppkt.PathAttributeMpReachNLRI:
			if typed.Nexthop.IsValid() {
				out.NextHop = typed.Nexthop
			}
		case *bgppkt.PathAttributeNextHop:
			if typed.Value.IsValid() {
				out.NextHop = typed.Value
			}
		case *bgppkt.PathAttributeCommunities:
			for _, raw := range typed.Value {
				out.Communities = append(
					out.Communities,
					bgpsession.Community{
						ASN:   uint16(raw >> communityASNShift),
						Value: uint16(raw & communityValueMask),
					},
				)
			}
		case *bgppkt.PathAttributeLargeCommunities:
			for _, value := range typed.Values {
				if value == nil {
					continue
				}

				out.LargeCommunities = append(
					out.LargeCommunities,
					bgpsession.LargeCommunity{
						GlobalAdmin: value.ASN,
						LocalData1:  value.LocalData1,
						LocalData2:  value.LocalData2,
					},
				)
			}
		}
	}

	return out, true
}

func emptyRoutePath() bgp.RoutePath {
	return bgp.RoutePath{
		Family:           bgp.RouteFamilyUnknown,
		Prefix:           netip.Prefix{},
		NextHop:          netip.Addr{},
		PeerAddress:      netip.Addr{},
		Best:             false,
		Stale:            false,
		Withdrawal:       false,
		PrependASN:       0,
		PrependCount:     0,
		MED:              nil,
		LocalPreference:  nil,
		Communities:      nil,
		LargeCommunities: nil,
	}
}

func packetCapsSupportIPv6GR(caps []bgppkt.ParameterCapabilityInterface) bool {
	for _, capability := range caps {
		gr, ok := capability.(*bgppkt.CapGracefulRestart)
		if !ok {
			continue
		}

		for _, tuple := range gr.Tuples {
			if tuple.AFI == bgppkt.AFI_IP6 && tuple.SAFI == bgppkt.SAFI_UNICAST {
				return true
			}
		}
	}

	return false
}

func peerAfiSafiIPv6GR(afiSafis []*apipb.AfiSafi) bool {
	for _, afiSafi := range afiSafis {
		family := afiSafi.GetConfig().GetFamily()
		if family == nil || family.GetAfi() != apipb.Family_AFI_IP6 ||
			family.GetSafi() != apipb.Family_SAFI_UNICAST {
			continue
		}

		if afiSafi.GetMpGracefulRestart().GetState().GetEnabled() {
			return true
		}
	}

	return false
}

func peerAFI(afiSafis []*apipb.AfiSafi) string {
	for _, afiSafi := range afiSafis {
		if afiSafi == nil || afiSafi.GetConfig() == nil || afiSafi.GetConfig().GetFamily() == nil {
			continue
		}

		if afiSafi.GetConfig().GetFamily().GetAfi() == apipb.Family_AFI_IP6 {
			return "ipv6"
		}
	}

	return "ipv4"
}
