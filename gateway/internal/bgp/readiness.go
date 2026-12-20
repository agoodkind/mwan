package bgp

// A BGP speaker with RequireReady waits for the interface manager to determine
// forwarding readiness before starting GoBGP peering. The speaker populates
// the global routing table for each determined family before adding that
// family's peers, so GoBGP sends announced routes before its End-of-RIB marker.
//
// Example:
//
//	speaker.Start(ctx) skips StartBgp and AddPeer while readiness is undetermined
//	speaker.ReconcileReadiness(ctx, StatusReady, StatusNotDetermined) calls StartBgp, AddPath IPv4, AddPeer IPv4

import (
	"context"
	"errors"
	"fmt"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/server"

	"goodkind.io/mwan/gateway/internal/forwardingready"
)

var errSpeakerNotStarted = errors.New("bgp speaker is not started")

func isDeterminedStatus(status forwardingready.Status) bool {
	return status == forwardingready.StatusReady || status == forwardingready.StatusNotReady
}

func (s *Speaker) startBGPLocked(ctx context.Context) error {
	if s.bgpStarted {
		return nil
	}

	global := &apipb.Global{
		Asn:        s.cfg.ASN,
		RouterId:   s.cfg.RouterID,
		ListenPort: s.cfg.ListenPort,
	}
	if s.cfg.GracefulRestart.Enabled {
		global.GracefulRestart = &apipb.GracefulRestart{
			Enabled:             true,
			RestartTime:         s.cfg.GracefulRestart.RestartTime,
			NotificationEnabled: s.cfg.GracefulRestart.NotificationEnabled,
		}
	}

	if err := s.server.StartBgp(ctx, &apipb.StartBgpRequest{Global: global}); err != nil {
		s.log.ErrorContext(ctx, "start bgp failed", "error", err)

		return fmt.Errorf("start bgp: %w", err)
	}

	watchCtx, watchCancel := context.WithCancel(context.WithoutCancel(ctx))
	if err := s.server.WatchEvent(
		watchCtx,
		server.WatchEventMessageCallbacks{
			OnPeerUpdate: func(event *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
				s.handlePeerUpdate(watchCtx, event)
			},
			OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
				s.handleBestPaths(watchCtx, paths)
			},
		},
		server.WatchPeer(),
		server.WatchBestPath(true),
	); err != nil {
		s.log.ErrorContext(ctx, "bgp watch event registration failed", "error", err)
	}

	s.watchCancel = watchCancel
	s.bgpStarted = true
	s.armSweepAfterStartupLocked()
	s.log.InfoContext(
		ctx,
		"bgp speaker started",
		"asn",
		s.cfg.ASN,
		"router_id",
		s.cfg.RouterID,
		"port",
		s.cfg.ListenPort,
	)

	return nil
}

// ReconcileReadiness updates route announcements and starts peering for each
// address family with a determined readiness status.
//
// When RequireReady is true, the speaker delays GoBGP startup and peer
// registration until at least one family reports StatusReady or
// StatusNotReady. It writes paths to the global RIB before adding peers so
// GoBGP transmits announced prefixes ahead of End-of-RIB.
//
//	err := speaker.ReconcileReadiness(
//		ctx,
//		forwardingready.StatusReady,
//		forwardingready.StatusNotDetermined,
//	)
//	if err != nil {
//		return err
//	}
func (s *Speaker) ReconcileReadiness(
	ctx context.Context,
	ipv4 forwardingready.Status,
	ipv6 forwardingready.Status,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.started {
		return errSpeakerNotStarted
	}

	updateV4 := isDeterminedStatus(ipv4)
	updateV6 := isDeterminedStatus(ipv6)
	if updateV4 {
		s.ipv4Determined = true
	}

	if updateV6 {
		s.ipv6Determined = true
	}

	if !s.ipv4Determined && !s.ipv6Determined {
		return nil
	}

	if err := s.startBGPLocked(ctx); err != nil {
		return err
	}

	if err := s.reconcileAnnouncementsLocked(
		ipv4 == forwardingready.StatusReady,
		ipv6 == forwardingready.StatusReady,
		updateV4,
		updateV6,
	); err != nil {
		return err
	}

	return s.addDeterminedPeersLocked(ctx)
}

func (s *Speaker) reconcileAnnouncementsLocked(
	ipv4 bool,
	ipv6 bool,
	updateV4 bool,
	updateV6 bool,
) error {
	if updateV4 && len(s.cfg.Announce.IPv4) > 0 && ipv4 != s.announcingV4 {
		for _, prefix := range s.cfg.Announce.IPv4 {
			var err error
			if ipv4 {
				err = s.addIPv4Path(prefix)
			} else {
				err = s.deleteIPv4Path(prefix)
			}

			if err != nil {
				s.log.Error(
					"reconcile ipv4 BGP announcement failed",
					"prefix",
					prefix,
					"error",
					err,
				)

				return fmt.Errorf("reconcile ipv4 %s: %w", prefix, err)
			}
		}

		s.announcingV4 = ipv4
	}

	if updateV6 && len(s.cfg.Announce.IPv6) > 0 && ipv6 != s.announcingV6 {
		for _, prefix := range s.cfg.Announce.IPv6 {
			var err error
			if ipv6 {
				err = s.addIPv6Path(prefix)
			} else {
				err = s.deleteIPv6Path(prefix)
			}

			if err != nil {
				s.log.Error(
					"reconcile ipv6 BGP announcement failed",
					"prefix",
					prefix,
					"error",
					err,
				)

				return fmt.Errorf("reconcile ipv6 %s: %w", prefix, err)
			}
		}

		s.announcingV6 = ipv6
	}

	s.announcing = (len(s.cfg.Announce.IPv4) == 0 || s.announcingV4) &&
		(len(s.cfg.Announce.IPv6) == 0 || s.announcingV6) &&
		(len(s.cfg.Announce.IPv4) > 0 || len(s.cfg.Announce.IPv6) > 0)

	return nil
}

func (s *Speaker) addDeterminedPeersLocked(ctx context.Context) error {
	if s.ipv4Determined && !s.ipv4PeersAdded {
		if err := s.addIPv4NeighborsLocked(ctx); err != nil {
			return err
		}

		s.ipv4PeersAdded = true
	}

	if s.ipv6Determined && !s.ipv6PeersAdded {
		if err := s.addIPv6NeighborsLocked(ctx); err != nil {
			return err
		}

		s.ipv6PeersAdded = true
	}

	v4ReadyForDynamic := s.ipv4Determined || len(s.cfg.Announce.IPv4) == 0
	v6ReadyForDynamic := s.ipv6Determined || len(s.cfg.Announce.IPv6) == 0
	if v4ReadyForDynamic && v6ReadyForDynamic && !s.dynPeersAdded {
		if err := s.addDynamicPeers(ctx); err != nil {
			return err
		}

		s.dynPeersAdded = true
	}

	return nil
}

func (s *Speaker) addIPv4NeighborsLocked(ctx context.Context) error {
	for _, neighbor := range s.cfg.Neighbors {
		if err := s.addPeer(ctx, neighbor.Address, false); err != nil {
			s.log.ErrorContext(ctx, "add BGP peer failed", "peer", neighbor.Address, "error", err)

			return fmt.Errorf("add peer %s: %w", neighbor.Address, err)
		}
	}

	return nil
}

func (s *Speaker) addIPv6NeighborsLocked(ctx context.Context) error {
	for _, neighbor := range s.cfg.NeighborsV6 {
		if err := s.addPeer(ctx, neighbor.Address, true); err != nil {
			s.log.ErrorContext(ctx, "add BGP peer failed", "peer", neighbor.Address, "error", err)

			return fmt.Errorf("add peer %s: %w", neighbor.Address, err)
		}
	}

	return nil
}
