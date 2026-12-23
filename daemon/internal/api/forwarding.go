package api

import (
	"context"

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsreport"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// BGPController isolates Server from the concrete GoBGP speaker for testing.
type BGPController interface {
	Status(ctx context.Context) ibgp.Status
	IsEstablished(ctx context.Context) bool
	AnnounceDefault() error
	WithdrawDefault() error
	SetDefaultAnnouncements(ipv4, ipv6 bool) error
	ReconcileForwarding(ctx context.Context, ipv4, ipv6 forwarding.Status) error
}

// Dependencies supplies optional live subsystems to Server; nil fields
// disable those features.
type Dependencies struct {
	BGP              BGPController
	LiveState        *wanstate.Store
	ForwardingStatus func() forwarding.FamilyStatus
	OVSRules         func(
		ctx context.Context,
	) (configured bool, bridge string, rules []ovsreport.Rule, err error)
	CardMetricsConfigured func() bool
	Role                  string
	Dataplane             string
	ConfigPath            string
	NetworkPath           string
	AnnounceIPv4          bool
	AnnounceIPv6          bool
	RequireAllFamilies    bool
}

// UpdateForwardingStatus records the latest per-family forwarding state from
// the controller loop and reconciles BGP default-route announcements.
//
// Under Server.forwardingMu, it stores status for GetHealth and
// GetForwardingStatus. When Server.bgp is configured and an operator has not
// manually withdrawn routes via WithdrawRoutes, it calls
// BGPController.ReconcileForwarding and logs any failure through Server.log.
//
// Example:
//
//	Input:  IPv4 StatusUp and IPv6 StatusDown reported on enatt0
//	Output: BGP announces 0.0.0.0/0 and withdraws ::/0.
func (s *Server) UpdateForwardingStatus(ctx context.Context, status forwarding.FamilyStatus) {
	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()

	s.lastForwarding = status
	s.hasForwarding = true
	if s.bgp == nil || s.manualWithdraw {
		return
	}

	if err := s.bgp.ReconcileForwarding(ctx, status.IPv4, status.IPv6); err != nil {
		s.log.ErrorContext(ctx, "reconcile BGP forwarding announcements failed", "error", err)
	}
}

func (s *Server) currentForwardingStatus() forwarding.FamilyStatus {
	if s.forwardingStatus != nil {
		return s.forwardingStatus()
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()
	if !s.hasForwarding {
		return forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		}
	}

	return s.lastForwarding
}
