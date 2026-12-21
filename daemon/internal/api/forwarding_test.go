package api

import (
	"context"
	"errors"
	"sync"
	"testing"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/forwarding"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeBGPController struct {
	mu             sync.Mutex
	announcingV4   bool
	announcingV6   bool
	established    bool
	peers          []bgp.PeerState
	reconcileCalls []forwarding.FamilyStatus
	announceCalls  int
	withdrawCalls  int
	reconcileErr   error
	announceErr    error
	withdrawErr    error
	setDefaultErr  error
}

func (f *fakeBGPController) Status(context.Context) bgp.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	peers := make([]bgp.PeerState, len(f.peers))
	copy(peers, f.peers)

	return bgp.Status{
		Announcing:   f.announcingV4 && f.announcingV6,
		AnnouncingV4: f.announcingV4,
		AnnouncingV6: f.announcingV6,
		Peers:        peers,
	}
}

func (f *fakeBGPController) IsEstablished(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.established
}

func (f *fakeBGPController) AnnounceDefault() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.announceCalls++
	if f.announceErr != nil {
		return f.announceErr
	}

	f.announcingV4 = true
	f.announcingV6 = true

	return nil
}

func (f *fakeBGPController) WithdrawDefault() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawCalls++
	if f.withdrawErr != nil {
		return f.withdrawErr
	}

	f.announcingV4 = false
	f.announcingV6 = false

	return nil
}

func (f *fakeBGPController) SetDefaultAnnouncements(ipv4, ipv6 bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setDefaultErr != nil {
		return f.setDefaultErr
	}

	f.announcingV4 = ipv4
	f.announcingV6 = ipv6

	return nil
}

func (f *fakeBGPController) ReconcileForwarding(
	_ context.Context,
	ipv4 forwarding.Status,
	ipv6 forwarding.Status,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconcileCalls = append(f.reconcileCalls, forwarding.FamilyStatus{IPv4: ipv4, IPv6: ipv6})
	if f.reconcileErr != nil {
		return f.reconcileErr
	}

	if ipv4 == forwarding.StatusUp {
		f.announcingV4 = true
	} else if ipv4 == forwarding.StatusDown {
		f.announcingV4 = false
	}

	if ipv6 == forwarding.StatusUp {
		f.announcingV6 = true
	} else if ipv6 == forwarding.StatusDown {
		f.announcingV6 = false
	}

	return nil
}

func TestBackupBGPAnnouncesEachReadyFamily(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var mu sync.Mutex
	current := forwarding.FamilyStatus{
		IPv4: forwarding.StatusDown,
		IPv6: forwarding.StatusDown,
	}
	controller := &fakeBGPController{established: true}
	srv := NewServer(
		testLogger(t),
		Dependencies{
			BGP: controller,
			ForwardingStatus: func() forwarding.FamilyStatus {
				mu.Lock()
				defer mu.Unlock()

				return current
			},
			AnnounceIPv4:       true,
			AnnounceIPv6:       true,
			RequireAllFamilies: false,
		},
	)
	client := startTestServer(t, srv)

	resp, err := client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("AnnounceRoutes zero families: response=%v error=%v", resp, err)
	}

	mu.Lock()
	current = forwarding.FamilyStatus{IPv4: forwarding.StatusUp, IPv6: forwarding.StatusDown}
	mu.Unlock()

	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("AnnounceRoutes IPv4: response=%v error=%v", resp, err)
	}

	reported, err := client.GetBGPStatus(ctx, &mwanv1.GetBGPStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if reported.GetAnnouncing() || !reported.GetAnnouncingIpv4() || reported.GetAnnouncingIpv6() {
		t.Fatalf("GetBGPStatus IPv4: %+v", reported)
	}

	mu.Lock()
	current = forwarding.FamilyStatus{IPv4: forwarding.StatusDown, IPv6: forwarding.StatusUp}
	mu.Unlock()

	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("AnnounceRoutes IPv6: response=%v error=%v", resp, err)
	}

	reported, err = client.GetBGPStatus(ctx, &mwanv1.GetBGPStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if reported.GetAnnouncingIpv4() || !reported.GetAnnouncingIpv6() {
		t.Fatalf("GetBGPStatus IPv6: %+v", reported)
	}
}

func TestPrimaryBGPRequiresAllFamiliesAndRespectsManualWithdraw(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	controller := &fakeBGPController{established: true}
	srv := NewServer(
		testLogger(t),
		Dependencies{
			BGP:                controller,
			AnnounceIPv4:       true,
			AnnounceIPv6:       true,
			RequireAllFamilies: true,
		},
	)
	client := startTestServer(t, srv)

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusDown,
			IPv6: forwarding.StatusDown,
		},
	)

	resp, err := client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("unready primary announce: response=%v error=%v", resp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusDown,
		},
	)
	st := controller.Status(ctx)
	if !st.AnnouncingV4 || st.AnnouncingV6 {
		t.Fatalf("v4-only announcements: %+v", st)
	}

	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("partially ready primary announce: response=%v error=%v", resp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("ready primary announce: response=%v error=%v", resp, err)
	}

	st = controller.Status(ctx)
	if !st.AnnouncingV4 || !st.AnnouncingV6 {
		t.Fatalf("ready announcements: %+v", st)
	}

	wresp, err := client.WithdrawRoutes(ctx, &mwanv1.WithdrawRoutesRequest{})
	if err != nil || !wresp.GetSuccess() {
		t.Fatalf("WithdrawRoutes: response=%v error=%v", wresp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	st = controller.Status(ctx)
	if st.AnnouncingV4 || st.AnnouncingV6 {
		t.Fatalf("manual withdrawal was reversed: %+v", st)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusDown,
		},
	)
	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || resp.GetSuccess() {
		t.Fatalf("recovery before IPv6 up: response=%v error=%v", resp, err)
	}

	srv.UpdateForwardingStatus(
		ctx,
		forwarding.FamilyStatus{
			IPv4: forwarding.StatusUp,
			IPv6: forwarding.StatusUp,
		},
	)
	resp, err = client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("recovery after both families up: response=%v error=%v", resp, err)
	}
}

func TestBGPControlUngatedAndUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	noBGP := startTestServer(t, NewServer(testLogger(t), Dependencies{}))
	if _, err := noBGP.GetBGPStatus(
		ctx,
		&mwanv1.GetBGPStatusRequest{},
	); status.Code(err) != codes.Unavailable {
		t.Fatalf("GetBGPStatus without BGP: err=%v, want Unavailable", err)
	}

	if _, err := noBGP.AnnounceRoutes(
		ctx,
		&mwanv1.AnnounceRoutesRequest{},
	); status.Code(err) != codes.Unavailable {
		t.Fatalf("AnnounceRoutes without BGP: err=%v, want Unavailable", err)
	}

	if _, err := noBGP.WithdrawRoutes(
		ctx,
		&mwanv1.WithdrawRoutesRequest{},
	); status.Code(err) != codes.Unavailable {
		t.Fatalf("WithdrawRoutes without BGP: err=%v, want Unavailable", err)
	}

	controller := &fakeBGPController{}
	client := startTestServer(t, NewServer(testLogger(t), Dependencies{BGP: controller}))
	resp, err := client.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil || !resp.GetSuccess() || controller.announceCalls != 1 {
		t.Fatalf(
			"ungated AnnounceRoutes: resp=%v err=%v calls=%d",
			resp,
			err,
			controller.announceCalls,
		)
	}

	controller.withdrawErr = errors.New("withdraw failed")
	wresp, err := client.WithdrawRoutes(ctx, &mwanv1.WithdrawRoutesRequest{})
	if err != nil || wresp.GetSuccess() || wresp.GetError() != "withdraw failed" {
		t.Fatalf("WithdrawRoutes error: resp=%v err=%v", wresp, err)
	}
}
