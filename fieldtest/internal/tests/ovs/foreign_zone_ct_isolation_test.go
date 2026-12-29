package ovs

import (
	"errors"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestCTFlushForeignZoneIsolationSpec(t *testing.T) {
	t.Parallel()

	tc := CTFlushForeignZoneIsolation()
	if tc.ID != ctFlushForeignZoneID {
		t.Fatalf("ID = %q, want %q", tc.ID, ctFlushForeignZoneID)
	}

	var hasForeignReturnRoute bool

	for _, port := range tc.Ports {
		if port.Namespace != ispBNamespace || port.Link != linkISPB {
			continue
		}

		for _, rt := range port.Routes {
			if rt.Dst == netip.MustParsePrefix("203.0.113.10/32") &&
				rt.Via == netip.MustParseAddr("198.51.101.10") {
				hasForeignReturnRoute = true
			}
		}
	}

	if !hasForeignReturnRoute {
		t.Fatalf("missing foreign zone return route 203.0.113.10/32 via 198.51.101.10 on isp-b")
	}
}

func TestCTFlushForeignZoneIsolationHappyPath(t *testing.T) {
	t.Parallel()

	samePubIP := netip.MustParseAddr("203.0.113.10")

	host := &fakeCTFlushIsoHost{
		ispAPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(samePubIP, ctFlushIsoConns),
				},
				{
					Total:     ctFlushIsoConns,
					Succeeded: 0,
					Failed:    ctFlushIsoConns,
				},
			},
		},
		ispBPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(samePubIP, ctFlushIsoConns),
				},
			},
		},
		churnReport: runner.TCPChurnReport{
			Attempted:  ctFlushIsoPostConns,
			Succeeded:  ctFlushIsoPostConns,
			Failed:     0,
			WrongSrcIP: 0,
		},
	}
	gw := &fakeCTFlushGateway{}
	tc := newCTFlushForeignZoneIsolation(fakeCTFlushIsoTiming())

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}
}

func TestCTFlushForeignZoneIsolationFailsWhenZone30Drops(t *testing.T) {
	t.Parallel()

	samePubIP := netip.MustParseAddr("203.0.113.10")

	host := &fakeCTFlushIsoHost{
		ispAPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(samePubIP, ctFlushIsoConns),
				},
				{
					Total:     ctFlushIsoConns,
					Succeeded: 0,
					Failed:    ctFlushIsoConns,
				},
			},
		},
		ispBPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(samePubIP, ctFlushIsoConns),
				},
				{
					Total:     ctFlushIsoConns,
					Succeeded: 0,
					Failed:    ctFlushIsoConns,
				},
			},
		},
	}
	gw := &fakeCTFlushGateway{}
	tc := newCTFlushForeignZoneIsolation(fakeCTFlushIsoTiming())

	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errCTFlushForeignZoneDropped) {
		t.Fatalf("Action() error = %v, want %v", err, errCTFlushForeignZoneDropped)
	}
}
