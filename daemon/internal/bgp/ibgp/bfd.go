package ibgp

// BFD configures optional single-hop Bidirectional Forwarding Detection on
// internal BGP peers and raises alerts when a configured BFD session is not
// up.
//
// Example:
//
//	When peer 10.250.250.1 has BFD enabled and reports state DOWN,
//	CheckBFDAlerts raises ibgp_bfd_down and resolves it once state is UP.

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/notify"
)

const (
	bfdSingleHopPort     = 3784
	alertKindIBGPBFDDown = "ibgp_bfd_down"
)

// SetAlerts attaches an alert notifier so the speaker raises and resolves
// alerts when a configured internal BFD session is not up.
//
// Callstack: start > bgp > [alerts] > notify
//
// Called by:
//
//	BGPRunner.Start (service.go)
//
// What it does:
//  1. Stores alerts under the speaker mutex; nil disables BFD alerts.
//
// Example:
//
//	Attaching the daemon notify.Manager raises ibgp_bfd_down when peer
//	10.0.0.2 reports BFD state DOWN and resolves it when state is UP.
func (s *Speaker) SetAlerts(alerts notify.Notifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = alerts
}

// CheckBFDAlerts queries GoBGP peer states and updates ibgp_bfd_down alerts
// for every peer with BFD configured.
//
// Callstack: reconcile / bgp > [bfd alerts] > notify
//
// Called by:
//
//	ReconcileForwarding (forwarding.go)
//	handlePeerUpdate (speaker.go)
//
// Calls:
//   - Peers (speaker.go)
//
// What it does:
//  1. Reads live peers from GoBGP when the speaker is running.
//  2. Raises ibgp_bfd_down for any peer with BFDConfigured true and
//     BFDState other than UP, and resolves cleared peers.
//
// Example:
//
//	When peer 10.0.0.2 has BFD enabled and state DOWN, CheckBFDAlerts
//	emits ibgp_bfd_down keyed by "10.0.0.2".
func (s *Speaker) CheckBFDAlerts(ctx context.Context) {
	_, _ = s.Peers(ctx)
}

func (s *Speaker) evaluateBFDAlerts(ctx context.Context, peers []PeerState) {
	s.mu.Lock()
	alerts := s.alerts
	if alerts == nil {
		s.mu.Unlock()

		return
	}

	prevAlerted := make(map[string]struct{}, len(s.bfdAlertPeers))
	for addr := range s.bfdAlertPeers {
		prevAlerted[addr] = struct{}{}
	}

	downPeers := make([]PeerState, 0)
	resolvedAddrs := make([]string, 0)
	nextAlerted := make(map[string]struct{})
	seen := make(map[string]struct{}, len(peers))

	for _, peer := range peers {
		if peer.Address == "" {
			continue
		}

		seen[peer.Address] = struct{}{}
		if peer.BFDConfigured && peer.BFDState != "UP" {
			nextAlerted[peer.Address] = struct{}{}
			downPeers = append(downPeers, peer)
		} else if _, wasAlerted := prevAlerted[peer.Address]; wasAlerted ||
			alerts.Active(alertKindIBGPBFDDown, peer.Address) {
			resolvedAddrs = append(resolvedAddrs, peer.Address)
		}
	}

	for addr := range prevAlerted {
		if _, stillPresent := seen[addr]; !stillPresent {
			resolvedAddrs = append(resolvedAddrs, addr)
		}
	}

	s.bfdAlertPeers = nextAlerted
	s.mu.Unlock()

	now := time.Now()

	for _, peer := range downPeers {
		alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    alertKindIBGPBFDDown,
				Key:     peer.Address,
				Message: "internal BGP peer BFD session is not up",
				Fields: []slog.Attr{
					slog.String("peer", peer.Address),
					slog.String("bfd_state", peer.BFDState),
				},
			},
		)
	}

	for _, addr := range resolvedAddrs {
		alerts.Resolve(
			ctx,
			alertKindIBGPBFDDown,
			addr,
			"internal BGP peer BFD session recovered",
			slog.String("peer", addr),
		)
	}
}

func formatBFDState(state apipb.BfdSessionState) string {
	return strings.TrimPrefix(state.String(), "BFD_SESSION_STATE_")
}

func bfdPeerConfig(timers *bfd.Timers) *apipb.BfdPeerConfig {
	if timers == nil {
		return nil
	}

	const micros = uint32(time.Millisecond / time.Microsecond)

	return &apipb.BfdPeerConfig{
		Enabled:                  true,
		Port:                     bfdSingleHopPort,
		Multihop:                 false,
		DesiredMinimumTxInterval: timers.MinTxMillis * micros,
		RequiredMinimumReceive:   timers.MinRxMillis * micros,
		DetectionMultiplier:      uint32(timers.Multiplier),
	}
}

func peerAddressForConfig(neighbor bgp.NeighborConfig) string {
	if neighbor.BFD == nil || neighbor.Interface == "" {
		return neighbor.Address
	}

	addr, err := netip.ParseAddr(neighbor.Address)
	if err != nil {
		return neighbor.Address
	}

	if addr.Is6() && addr.IsLinkLocalUnicast() && addr.Zone() == "" {
		return addr.WithZone(neighbor.Interface).String()
	}

	return neighbor.Address
}
