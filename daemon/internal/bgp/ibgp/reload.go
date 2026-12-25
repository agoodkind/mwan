package ibgp

// Reload applies internal BGP neighbor, timer, and graceful-restart updates
// to a running GoBGP speaker without restarting mwan-daemon.
//
// Example:
//
//	Adding neighbor 10.0.0.3 on SIGHUP calls AddPeer on the running GoBGP
//	server while leaving established neighbor 10.0.0.2 untouched.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	apipb "github.com/osrg/gobgp/v4/api"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/bgp"
)

// ErrRestartRequired reports a global BGP setting change that GoBGP cannot
// apply without restarting the speaker.
var ErrRestartRequired = errors.New("bgp speaker reload requires a restart")

// Reload updates static neighbors, dynamic neighbors, timers, and graceful
// restart settings on the embedded GoBGP speaker at runtime.
//
// Callstack: reload > daemon > [bgp reload] > GoBGP
//
// Called by:
//
//	BGPRunner.ApplyReload (service.go)
//
// Calls:
//   - reconcileStaticPeersLocked (reload.go)
//   - reconcileDynamicPeersLocked (reload.go)
//
// What it does:
//  1. Rejects global changes (ASN, RouterID,
//     ListenPort, NextHopV6, or Announce).
//  2. If GoBGP has not started yet, stores the
//     updated peer and GR settings for startup.
//  3. Otherwise applies peer diffs via AddPeer,
//     DeletePeer, UpdatePeer, and peer-group RPCs.
//
// Example:
//
//	Replacing peer 10.0.0.2 with 10.0.0.3 calls
//	DeletePeer(10.0.0.2) and AddPeer(10.0.0.3).
func (s *Speaker) Reload(ctx context.Context, next bgp.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateGlobalReloadUnchanged(s.cfg, next); err != nil {
		return err
	}

	prev := s.cfg
	peerSettingsChanged := next.KeepaliveSeconds != prev.KeepaliveSeconds ||
		next.HoldSeconds != prev.HoldSeconds ||
		next.GracefulRestart != prev.GracefulRestart
	dynamicSettingsChanged := peerSettingsChanged ||
		!equalBFDTimers(prev.DynamicBFD, next.DynamicBFD)

	s.cfg.KeepaliveSeconds = next.KeepaliveSeconds
	s.cfg.HoldSeconds = next.HoldSeconds
	s.cfg.GracefulRestart = next.GracefulRestart
	s.cfg.DynamicBFD = cloneBFDTimers(next.DynamicBFD)
	s.cfg.Neighbors = cloneNeighborConfigs(next.Neighbors)
	s.cfg.NeighborsV6 = cloneNeighborConfigs(next.NeighborsV6)
	s.cfg.DynamicNeighborPrefixes = slices.Clone(next.DynamicNeighborPrefixes)

	if !s.started || !s.bgpStarted {
		return nil
	}

	var reloadErr error

	if s.ipv4PeersAdded {
		if err := s.reconcileStaticPeersLocked(
			ctx,
			prev.Neighbors,
			s.cfg.Neighbors,
			false,
			peerSettingsChanged,
		); err != nil {
			reloadErr = errors.Join(reloadErr, err)
		}
	}

	if s.ipv6PeersAdded {
		if err := s.reconcileStaticPeersLocked(
			ctx,
			prev.NeighborsV6,
			s.cfg.NeighborsV6,
			true,
			peerSettingsChanged,
		); err != nil {
			reloadErr = errors.Join(reloadErr, err)
		}
	}

	if s.dynPeersAdded {
		if err := s.reconcileDynamicPeersLocked(
			ctx,
			prev.DynamicNeighborPrefixes,
			s.cfg.DynamicNeighborPrefixes,
			dynamicSettingsChanged,
		); err != nil {
			reloadErr = errors.Join(reloadErr, err)
		}
	}

	return reloadErr
}

func validateGlobalReloadUnchanged(prev, next bgp.Config) error {
	if prev.Enabled != next.Enabled ||
		prev.ASN != next.ASN ||
		prev.RouterID != next.RouterID ||
		prev.ListenPort != next.ListenPort ||
		prev.NextHopV6 != next.NextHopV6 ||
		!slices.Equal(prev.Announce.IPv4, next.Announce.IPv4) ||
		!slices.Equal(prev.Announce.IPv6, next.Announce.IPv6) {
		return ErrRestartRequired
	}

	return nil
}

func (s *Speaker) reconcileStaticPeersLocked(
	ctx context.Context,
	prev []bgp.NeighborConfig,
	next []bgp.NeighborConfig,
	ipv6 bool,
	settingsChanged bool,
) error {
	prevByAddr := make(map[string]bgp.NeighborConfig, len(prev))
	for _, neighbor := range prev {
		prevByAddr[neighbor.Address] = neighbor
	}

	nextByAddr := make(map[string]bgp.NeighborConfig, len(next))
	for _, neighbor := range next {
		nextByAddr[neighbor.Address] = neighbor
	}

	var reconcileErr error

	for _, neighbor := range prev {
		if _, kept := nextByAddr[neighbor.Address]; kept {
			continue
		}

		req := &apipb.DeletePeerRequest{Address: peerAddressForConfig(neighbor)}
		if err := s.server.DeletePeer(ctx, req); err != nil {
			s.log.ErrorContext(
				ctx,
				"delete bgp peer api failed",
				"peer",
				neighbor.Address,
				"error",
				err,
			)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf("delete peer %s: %w", neighbor.Address, err),
			)
		}
	}

	for _, neighbor := range next {
		old, existed := prevByAddr[neighbor.Address]
		if !existed {
			if err := s.addPeerWithRestart(ctx, neighbor, ipv6, false); err != nil {
				reconcileErr = errors.Join(
					reconcileErr,
					fmt.Errorf("add peer %s: %w", neighbor.Address, err),
				)
			}

			continue
		}

		if settingsChanged || !equalNeighborConfig(old, neighbor) {
			peer := s.buildPeer(neighbor, ipv6, false)
			if _, err := s.server.UpdatePeer(
				ctx,
				&apipb.UpdatePeerRequest{Peer: peer},
			); err != nil {
				s.log.ErrorContext(
					ctx,
					"update bgp peer api failed",
					"peer",
					neighbor.Address,
					"error",
					err,
				)
				reconcileErr = errors.Join(
					reconcileErr,
					fmt.Errorf("update peer %s: %w", neighbor.Address, err),
				)
			}
		}
	}

	return reconcileErr
}

func equalNeighborConfig(left, right bgp.NeighborConfig) bool {
	return left.Address == right.Address &&
		left.Interface == right.Interface &&
		equalBFDTimers(left.BFD, right.BFD)
}

func equalBFDTimers(left, right *bfd.Timers) bool {
	if left == nil || right == nil {
		return left == right
	}

	return *left == *right
}

func cloneBFDTimers(timers *bfd.Timers) *bfd.Timers {
	if timers == nil {
		return nil
	}

	copied := *timers

	return &copied
}

func cloneNeighborConfigs(neighbors []bgp.NeighborConfig) []bgp.NeighborConfig {
	if neighbors == nil {
		return nil
	}

	cloned := make([]bgp.NeighborConfig, len(neighbors))
	for i, neighbor := range neighbors {
		cloned[i] = bgp.NeighborConfig{
			Address:   neighbor.Address,
			Interface: neighbor.Interface,
			BFD:       cloneBFDTimers(neighbor.BFD),
		}
	}

	return cloned
}

func (s *Speaker) reconcileDynamicPeersLocked(
	ctx context.Context,
	prev []netip.Prefix,
	next []netip.Prefix,
	settingsChanged bool,
) error {
	if len(prev) == 0 && len(next) == 0 {
		return nil
	}

	if len(prev) == 0 {
		return s.addDynamicGroupForReloadLocked(ctx, next)
	}

	if len(next) == 0 {
		return s.removeDynamicGroupForReloadLocked(ctx, prev)
	}

	var reconcileErr error

	if settingsChanged {
		peerGroup := s.dynamicPeerGroup(false)
		if _, err := s.server.UpdatePeerGroup(
			ctx,
			&apipb.UpdatePeerGroupRequest{PeerGroup: peerGroup},
		); err != nil {
			s.log.ErrorContext(
				ctx,
				"update dynamic BGP peer group failed",
				"peer_group",
				dynamicPeerGroupName,
				"error",
				err,
			)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf("update dynamic BGP peer group: %w", err),
			)
		}
	}

	for _, prefix := range prev {
		if slices.Contains(next, prefix) {
			continue
		}

		req := &apipb.DeleteDynamicNeighborRequest{
			Prefix:    prefix.String(),
			PeerGroup: dynamicPeerGroupName,
		}
		if err := s.server.DeleteDynamicNeighbor(ctx, req); err != nil {
			s.log.ErrorContext(
				ctx,
				"delete dynamic BGP neighbor failed",
				"dynamic_neighbor_prefix",
				prefix,
				"error",
				err,
			)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf("delete dynamic BGP neighbor %s: %w", prefix, err),
			)
		}
	}

	for _, prefix := range next {
		if slices.Contains(prev, prefix) {
			continue
		}

		req := &apipb.AddDynamicNeighborRequest{
			DynamicNeighbor: &apipb.DynamicNeighbor{
				Prefix:    prefix.String(),
				PeerGroup: dynamicPeerGroupName,
			},
		}
		if err := s.server.AddDynamicNeighbor(ctx, req); err != nil {
			s.log.ErrorContext(
				ctx,
				"add dynamic BGP neighbor failed",
				"dynamic_neighbor_prefix",
				prefix,
				"error",
				err,
			)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf("add dynamic BGP neighbor %s: %w", prefix, err),
			)
		}
	}

	return reconcileErr
}

func (s *Speaker) addDynamicGroupForReloadLocked(
	ctx context.Context,
	prefixes []netip.Prefix,
) error {
	peerGroup := s.dynamicPeerGroup(false)
	if err := s.server.AddPeerGroup(
		ctx,
		&apipb.AddPeerGroupRequest{PeerGroup: peerGroup},
	); err != nil {
		s.log.ErrorContext(
			ctx,
			"add dynamic BGP peer group failed",
			"dynamic_neighbor_prefixes",
			prefixes,
			"error",
			err,
		)

		return fmt.Errorf("add dynamic BGP peer group: %w", err)
	}

	var addErr error

	for _, prefix := range prefixes {
		req := &apipb.AddDynamicNeighborRequest{
			DynamicNeighbor: &apipb.DynamicNeighbor{
				Prefix:    prefix.String(),
				PeerGroup: dynamicPeerGroupName,
			},
		}
		if err := s.server.AddDynamicNeighbor(ctx, req); err != nil {
			s.log.ErrorContext(
				ctx,
				"add dynamic BGP neighbor failed",
				"dynamic_neighbor_prefix",
				prefix,
				"error",
				err,
			)
			addErr = errors.Join(addErr, fmt.Errorf("add dynamic BGP neighbor %s: %w", prefix, err))
		}
	}

	return addErr
}

func (s *Speaker) removeDynamicGroupForReloadLocked(
	ctx context.Context,
	prefixes []netip.Prefix,
) error {
	if s.dynamicRestartTimer != nil {
		s.dynamicRestartTimer.Stop()
		s.dynamicRestartTimer = nil
	}

	var deleteErr error

	for _, prefix := range prefixes {
		req := &apipb.DeleteDynamicNeighborRequest{
			Prefix:    prefix.String(),
			PeerGroup: dynamicPeerGroupName,
		}
		if err := s.server.DeleteDynamicNeighbor(ctx, req); err != nil {
			s.log.ErrorContext(
				ctx,
				"delete dynamic BGP neighbor failed",
				"dynamic_neighbor_prefix",
				prefix,
				"error",
				err,
			)
			deleteErr = errors.Join(
				deleteErr,
				fmt.Errorf("delete dynamic BGP neighbor %s: %w", prefix, err),
			)
		}
	}

	if err := s.server.DeletePeerGroup(
		ctx,
		&apipb.DeletePeerGroupRequest{Name: dynamicPeerGroupName},
	); err != nil {
		s.log.ErrorContext(
			ctx,
			"delete dynamic BGP peer group failed",
			"peer_group",
			dynamicPeerGroupName,
			"error",
			err,
		)
		deleteErr = errors.Join(deleteErr, fmt.Errorf("delete dynamic BGP peer group: %w", err))
	}

	return deleteErr
}
