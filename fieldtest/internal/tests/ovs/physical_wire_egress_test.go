package ovs

// Unit tests for physical-wire-egress-tx-phy verify scenario metadata,
// physical-wire egress versus loopback counter validation, missing-counter
// failures, and end-to-end action execution across MTU 1500 and 1600 without
// sleeping.
//
// Example:
//
//	A fake gateway returning p1 tx_packets_phy +5000 and p0 tx_packets_phy +10
//	fails ValidatePhysicalWireEgress with errPhyEgressLow, and a case where
//	both p0 and p1 transmit 5000 packets fails with errPhyLoopbackDetected.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakePhyEgressGateway struct {
	runner.Gateway
	snapshots []map[string]runner.PortPhyCounters
	errs      []error
	calls     [][]string
	idx       int
}

func (g *fakePhyEgressGateway) PortPhyCounters(
	_ context.Context,
	ports []string,
) (map[string]runner.PortPhyCounters, error) {
	g.calls = append(g.calls, slices.Clone(ports))

	cur := g.idx
	g.idx++

	if cur < len(g.errs) && g.errs[cur] != nil {
		return nil, g.errs[cur]
	}

	if cur >= len(g.snapshots) {
		return nil, errPhyPortMissing
	}

	return g.snapshots[cur], nil
}

type fakePhyEgressHost struct {
	runner.Host
	mtus    []int
	reports []runner.StreamReport
	err     error
}

func (h *fakePhyEgressHost) RunStreams(
	_ context.Context,
	_ []runner.Stream,
	mtu int,
	ready chan<- struct{},
	stop <-chan struct{},
) ([]runner.StreamReport, error) {
	h.mtus = append(h.mtus, mtu)
	close(ready)
	<-stop

	if h.err != nil {
		return nil, h.err
	}

	return h.reports, nil
}

func TestPhysicalWireEgressTxPhySpec(t *testing.T) {
	t.Parallel()

	tc := PhysicalWireEgressTxPhy()
	if tc.ID != physicalWireEgressID {
		t.Fatalf("ID = %q, want %q", tc.ID, physicalWireEgressID)
	}

	if !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf("MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if tc.Offload == nil || tc.Offload.MinChipSharePercent != defaultMinChipSharePercent {
		t.Fatalf(
			"Offload = %+v, want MinChipSharePercent=%d",
			tc.Offload,
			defaultMinChipSharePercent,
		)
	}

	if tc.ExpectRouteRemovalWithin != 0 {
		t.Fatalf("ExpectRouteRemovalWithin = %v, want 0", tc.ExpectRouteRemovalWithin)
	}

	if tc.Action == nil {
		t.Fatal("Action is nil")
	}
}

func TestValidatePhysicalWireEgress(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		before    map[string]runner.PortPhyCounters
		after     map[string]runner.PortPhyCounters
		forwarded uint64
		wantErr   error
	}{
		{
			name: "valid outbound egress on p0",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 112, TxPacketsPhy: 5215},
				"p1": {RxPacketsPhy: 5308, TxPacketsPhy: 412},
			},
			forwarded: 5000,
			wantErr:   nil,
		},
		{
			name: "loopback out p1 with no p0 egress",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 105, TxPacketsPhy: 208},
				"p1": {RxPacketsPhy: 5305, TxPacketsPhy: 5405},
			},
			forwarded: 5000,
			wantErr:   errPhyEgressLow,
		},
		{
			name: "duplicated loopback out p1 alongside p0 egress",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 105, TxPacketsPhy: 5210},
				"p1": {RxPacketsPhy: 5305, TxPacketsPhy: 5405},
			},
			forwarded: 5000,
			wantErr:   errPhyLoopbackDetected,
		},
		{
			name: "p0 tx does not match p1 rx",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 105, TxPacketsPhy: 7200},
				"p1": {RxPacketsPhy: 5305, TxPacketsPhy: 410},
			},
			forwarded: 5000,
			wantErr:   errPhyEgressMismatch,
		},
		{
			name: "p1 rx below forwarded count",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 105, TxPacketsPhy: 5205},
				"p1": {RxPacketsPhy: 2300, TxPacketsPhy: 410},
			},
			forwarded: 5000,
			wantErr:   errPhyIngressLow,
		},
		{
			name: "missing p0 in after snapshot",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p1": {RxPacketsPhy: 5305, TxPacketsPhy: 410},
			},
			forwarded: 5000,
			wantErr:   errPhyPortMissing,
		},
		{
			name: "missing p1 in before snapshot",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 105, TxPacketsPhy: 5205},
				"p1": {RxPacketsPhy: 5305, TxPacketsPhy: 410},
			},
			forwarded: 5000,
			wantErr:   errPhyPortMissing,
		},
		{
			name: "counter regressed on p0",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 500},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 105, TxPacketsPhy: 400},
				"p1": {RxPacketsPhy: 5305, TxPacketsPhy: 410},
			},
			forwarded: 5000,
			wantErr:   errPhyCounterRegressed,
		},
		{
			name: "zero forwarded packets",
			before: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			after: map[string]runner.PortPhyCounters{
				"p0": {RxPacketsPhy: 100, TxPacketsPhy: 200},
				"p1": {RxPacketsPhy: 300, TxPacketsPhy: 400},
			},
			forwarded: 0,
			wantErr:   errPhyNoForwardedPackets,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := ValidatePhysicalWireEgress(tc.before, tc.after, tc.forwarded)
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("ValidatePhysicalWireEgress error = %v, want nil", err)
					}

					return
				}

				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidatePhysicalWireEgress error = %v, want %v", err, tc.wantErr)
				}
			},
		)
	}
}

func TestPhysicalWireEgressActionAcrossMTUs(t *testing.T) {
	t.Parallel()

	noWait := func(context.Context, time.Duration) error { return nil }
	action := newPhysicalWireEgressAction(noWait)

	gw := &fakePhyEgressGateway{
		snapshots: []map[string]runner.PortPhyCounters{
			{
				"p0": {RxPacketsPhy: 10, TxPacketsPhy: 20},
				"p1": {RxPacketsPhy: 30, TxPacketsPhy: 40},
			},
			{
				"p0": {RxPacketsPhy: 18, TxPacketsPhy: 5025},
				"p1": {RxPacketsPhy: 5036, TxPacketsPhy: 49},
			},
			{
				"p0": {RxPacketsPhy: 18, TxPacketsPhy: 5025},
				"p1": {RxPacketsPhy: 5036, TxPacketsPhy: 49},
			},
			{
				"p0": {RxPacketsPhy: 25, TxPacketsPhy: 10030},
				"p1": {RxPacketsPhy: 10040, TxPacketsPhy: 55},
			},
		},
	}
	host := &fakePhyEgressHost{
		reports: []runner.StreamReport{
			{Name: phyOutboundStreamName, Sent: 5000, Received: 5000},
		},
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1500 pass failed: %v", err)
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1600 pass failed: %v", err)
	}

	if !slices.Equal(host.mtus, []int{1500, 1600}) {
		t.Fatalf("host.mtus = %v, want [1500 1600]", host.mtus)
	}

	if len(gw.calls) != 4 {
		t.Fatalf("PortPhyCounters calls = %d, want 4", len(gw.calls))
	}
}

func TestPhysicalWireEgressActionFailsOnMissingCounterRead(t *testing.T) {
	t.Parallel()

	noWait := func(context.Context, time.Duration) error { return nil }
	action := newPhysicalWireEgressAction(noWait)

	sentinel := errors.New("ethtool -S missing tx_packets_phy")
	gw := &fakePhyEgressGateway{
		errs: []error{sentinel},
	}
	host := &fakePhyEgressHost{
		reports: []runner.StreamReport{
			{Name: phyOutboundStreamName, Sent: 5000, Received: 5000},
		},
	}

	err := action(t.Context(), host, gw)
	if !errors.Is(err, sentinel) {
		t.Fatalf("action error = %v, want %v", err, sentinel)
	}

	if len(host.mtus) != 0 {
		t.Fatalf("stream ran despite baseline counter failure: mtus=%v", host.mtus)
	}
}
