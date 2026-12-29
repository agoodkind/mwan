package ovs

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakePortForwardHost struct {
	runner.Host

	openSpecs []runner.ActiveTCPSpec
	failLabel int
}

func (h *fakePortForwardHost) OpenActiveTCP(
	_ context.Context,
	spec runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	h.openSpecs = append(h.openSpecs, spec)
	idx := len(h.openSpecs)

	return &runner.ActiveTCPHandle{
		ProbeEcho: func(context.Context) (runner.ActiveTCPReport, error) {
			if h.failLabel > 0 && idx == h.failLabel {
				return runner.ActiveTCPReport{
					Total:     spec.Connections,
					Succeeded: 0,
					Failed:    spec.Connections,
				}, nil
			}

			return runner.ActiveTCPReport{
				Total:          spec.Connections,
				Succeeded:      spec.Connections,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(spec.SrcIP, spec.Connections),
			}, nil
		},
		Close: func() error { return nil },
	}, nil
}

type fakePortForwardGateway struct {
	runner.Gateway

	ispAHealthy bool
	ispBHealthy bool
}

func (g *fakePortForwardGateway) ProviderStatuses(
	context.Context,
) ([]runner.ProviderStatus, error) {
	return []runner.ProviderStatus{
		{
			Name:        ispANamespace,
			LinkUp:      true,
			IPv4Healthy: g.ispAHealthy,
			IPv6Healthy: g.ispAHealthy,
		},
		{
			Name:        ispBNamespace,
			LinkUp:      true,
			IPv4Healthy: g.ispBHealthy,
			IPv6Healthy: g.ispBHealthy,
		},
	}, nil
}

func TestMultiISPPortForwardingSpec(t *testing.T) {
	t.Parallel()

	tc := MultiISPPortForwarding()
	if tc.ID != multiISPPortForwardingID {
		t.Fatalf("ID = %q, want %q", tc.ID, multiISPPortForwardingID)
	}

	if !tc.ActionBeforeTraffic || tc.WatchAfterAction || len(tc.Streams) != 12 {
		t.Fatalf(
			"spec = (before=%t watchAfter=%t streams=%d), want true/false/12",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			len(tc.Streams),
		)
	}

	var hasHostB bool

	for _, port := range tc.Ports {
		if port.Namespace != probeNamespace || port.Link != linkProbeNIC {
			continue
		}

		for _, lo := range port.LoopbackAddrs {
			if lo == netip.MustParsePrefix(pfInternalHostB+"/32") {
				hasHostB = true
			}
		}
	}

	if !hasHostB {
		t.Fatalf("probe port missing loopback %s/32", pfInternalHostB)
	}
}

func TestMultiISPPortForwardingActionHappyPath(t *testing.T) {
	t.Parallel()

	host := &fakePortForwardHost{}
	gw := &fakePortForwardGateway{ispAHealthy: true, ispBHealthy: true}

	var udpStreamsChecked int
	tc := newMultiISPPortForwarding(
		func(_ context.Context, _ runner.Host, streams []runner.Stream) error {
			udpStreamsChecked = len(streams)

			return nil
		},
	)

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if len(host.openSpecs) != 10 {
		t.Fatalf(
			"openSpecs count = %d, want 10 (5 TCP on isp-a + 5 TCP on isp-b)",
			len(host.openSpecs),
		)
	}

	if udpStreamsChecked != 10 {
		t.Fatalf(
			"isp-a UDP streams checked = %d, want 10 (5 inbound + 5 replies)",
			udpStreamsChecked,
		)
	}

	remapped := host.openSpecs[4]
	if remapped.Dst.Port() != 9002 ||
		remapped.ListenAddr != netip.MustParseAddrPort("10.0.0.3:9102") {
		t.Fatalf(
			"remapped TCP spec = (dst=%s listen=%s), want :9002 -> 10.0.0.3:9102",
			remapped.Dst,
			remapped.ListenAddr,
		)
	}
}

func TestMultiISPPortForwardingFailsWhenHealthHijacked(t *testing.T) {
	t.Parallel()

	host := &fakePortForwardHost{}
	gw := &fakePortForwardGateway{ispAHealthy: true, ispBHealthy: false}
	tc := newMultiISPPortForwarding(
		func(context.Context, runner.Host, []runner.Stream) error { return nil },
	)

	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errPortForwardHealthLost) {
		t.Fatalf("Action() error = %v, want %v", err, errPortForwardHealthLost)
	}
}
