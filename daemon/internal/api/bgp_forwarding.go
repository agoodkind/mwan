package api

import (
	"context"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// BGPController isolates Server from the concrete GoBGP speaker for testing.
type BGPController interface {
	Status(ctx context.Context) bgp.Status
	IsEstablished(ctx context.Context) bool
	AnnounceDefault() error
	WithdrawDefault() error
	SetDefaultAnnouncements(ipv4, ipv6 bool) error
	ReconcileForwarding(ctx context.Context, ipv4, ipv6 forwarding.Status) error
}

// Dependencies supplies optional live subsystems to Server; nil fields disable those features.
type Dependencies struct {
	BGP                BGPController
	LiveState          *wanstate.Store
	ForwardingStatus   func() forwarding.FamilyStatus
	OVSRules           func(ctx context.Context) (configured bool, bridge string, rules []ovsreport.Rule, err error)
	Role               string
	Dataplane          string
	ConfigPath         string
	AnnounceIPv4       bool
	AnnounceIPv6       bool
	RequireAllFamilies bool
}

// UpdateForwardingStatus preserves manual route withdrawals when reconciling BGP.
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

func (s *Server) currentForwardingStatus() (forwarding.FamilyStatus, bool) {
	if s.forwardingStatus != nil {
		return s.forwardingStatus(), true
	}

	s.forwardingMu.Lock()
	defer s.forwardingMu.Unlock()
	if !s.hasForwarding {
		return forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		}, false
	}

	return s.lastForwarding, true
}
