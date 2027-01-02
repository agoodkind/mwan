//go:build netns

package wanroutes

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	kernelwanroutes "goodkind.io/mwan/core/kernel/wanroutes"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/wanstate"
)

const (
	moduleName                      = "wan.routes"
	familyV4                        = "inet"
	familyV6                        = "inet6"
	catchAllPriority                = 50
	internalConnectedProtocol       = 148
	reasonTunnelLinkAbsent          = "tunnel link absent"
	reasonUnderlayNotReady          = "underlay not ready"
	reasonEndpointRouteAbsent       = "endpoint route absent"
	reasonProbePending              = "probe pending"
	reasonProbeFailed               = "probe failed"
	reasonGatewayUnavailable        = "gateway unavailable"
	reasonInternalRoutesUnavailable = "internal IPv4 routes unavailable"
	uncoveredInternalIPv4Error      = "no directly connected route covers internal-network-v4"
)

type namespaceModule struct {
	*kernelwanroutes.Module

	cfg kernelwanroutes.Config
}

func testConfig() kernelwanroutes.Config {
	return kernelwanroutes.Config{
		InternalInterfaces: []string{"vmbr250"},
		InternalNetworksV4: []string{"10.250.250.0/29"},
		WANs: []kernelwanroutes.WAN{
			{
				WANRef:        controller.WANRef{Name: "isp1", Iface: "isp0"},
				TableID:       100,
				FwMark:        1,
				FwMarkPrio:    100,
				FromPrio:      55,
				TranslationV4: &config.IPv4Translation{Mode: config.TranslationNAPT44},
				TranslationV6: testTranslation("3d06:bad:b01:1100::/56"),
				V4Source:      "",
				Tier:          0,
				Weight:        1,
			},
			{
				WANRef:        controller.WANRef{Name: "webpass", Iface: "webpass0"},
				TableID:       200,
				FwMark:        2,
				FwMarkPrio:    200,
				FromPrio:      56,
				TranslationV4: &config.IPv4Translation{Mode: config.TranslationNAPT44},
				TranslationV6: testTranslation("3d06:bad:b01:2200::/56"),
				V4Source:      "203.0.113.2",
				Tier:          0,
				Weight:        1,
			},
			{
				WANRef:        controller.WANRef{Name: "monkeybrains", Iface: "mbrains0"},
				TableID:       300,
				FwMark:        3,
				FwMarkPrio:    300,
				FromPrio:      57,
				TranslationV4: &config.IPv4Translation{Mode: config.TranslationNAPT44},
				TranslationV6: testTranslation("3d06:bad:b01:3300::/56"),
				V4Source:      "",
				Tier:          1,
				Weight:        1,
			},
		},
	}
}

func testTranslation(expected string) *config.IPv6Translation {
	return &config.IPv6Translation{
		Mode: config.TranslationNPTv6,
		NPT: &config.NPTv6Translation{
			InternalPrefix: netip.MustParsePrefix("3d06:bad:b01::/60"),
			ExternalSource: config.PrefixDelegated,
			ExpectedPrefix: netip.MustParsePrefix(expected),
		},
	}
}

func allHealthyRules(cfg kernelwanroutes.Config) []netstate.DesiredRule {
	return []netstate.DesiredRule{
		{Family: familyV4, Priority: 100, Mark: 1, TableID: 100},
		{Family: familyV6, Priority: 100, Mark: 1, TableID: 100},
		{Family: familyV6, Priority: 55, From: cfg.WANs[0].TranslationV6.NPT.ExpectedPrefix.String(), TableID: 100},
		{Family: familyV4, Priority: 200, Mark: 2, TableID: 200},
		{Family: familyV4, Priority: 56, From: cfg.WANs[1].V4Source, TableID: 200},
		{Family: familyV6, Priority: 200, Mark: 2, TableID: 200},
		{Family: familyV6, Priority: 56, From: cfg.WANs[1].TranslationV6.NPT.ExpectedPrefix.String(), TableID: 200},
		{Family: familyV4, Priority: 300, Mark: 3, TableID: 300},
		{Family: familyV6, Priority: 300, Mark: 3, TableID: 300},
		{Family: familyV6, Priority: 57, From: cfg.WANs[2].TranslationV6.NPT.ExpectedPrefix.String(), TableID: 300},
	}
}

func testEnvWithStore(store *wanstate.Store) *controller.Env {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	return &controller.Env{
		Log: slog.New(
			slog.NewTextHandler(
				io.Discard,
				&slog.HandlerOptions{Level: slog.LevelDebug},
			),
		),
		Alerts:    notify.FromConfig(notify.Config{}, log, nil),
		LiveState: store,
	}
}

func readyTranslations(cfg kernelwanroutes.Config) map[string]wanstate.MemberTranslation {
	translations := make(map[string]wanstate.MemberTranslation)

	for _, wan := range cfg.WANs {
		state := wanstate.MemberTranslation{
			V4: wanstate.FamilyTranslation{Ready: wan.TranslationV4 != nil},
			V6: wanstate.FamilyTranslation{Ready: wan.TranslationV6 != nil},
		}
		if wan.TranslationV6 != nil && wan.TranslationV6.NPT != nil {
			state.V6.ExternalPrefix = wan.TranslationV6.NPT.ExpectedPrefix
		}

		translations[wan.Name] = state
	}

	return translations
}

type fakeMonitorHub struct {
	mu       sync.Mutex
	channels map[string]chan netstate.Event
}

func (h *fakeMonitorHub) Factory() controller.MonitorFactory {
	return func(
		_ context.Context,
		_ *slog.Logger,
		cfg controller.MonitorConfig,
	) controller.MonitorHandle {
		ch := make(chan netstate.Event, 32)
		h.mu.Lock()
		if h.channels == nil {
			h.channels = make(map[string]chan netstate.Event)
		}
		h.channels[cfg.Iface] = ch
		h.mu.Unlock()

		return fakeMonitor{ch: ch}
	}
}

func (h *fakeMonitorHub) Deliver(event netstate.Event) {
	h.mu.Lock()
	ch := h.channels[event.Iface]
	h.mu.Unlock()

	if ch != nil {
		ch <- event
	}
}

type fakeMonitor struct {
	ch <-chan netstate.Event
}

func (m fakeMonitor) Events() <-chan netstate.Event {
	return m.ch
}
