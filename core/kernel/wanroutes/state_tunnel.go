package wanroutes

import (
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

func (m *Module) tunnelLinkApplied(wan WAN) bool {
	if m.Env == nil || m.Env.OwnedLinks == nil {
		return false
	}

	result, found := m.Env.OwnedLinks.Get(wan.Key())

	return found && result.Status == netstate.OwnedLinkReady
}

// Callers must lock the module.
func (m *Module) excludeUnreadyTunnelFamilies(
	current gateways,
	health netstate.HealthStates,
	translations map[string]wanstate.MemberTranslation,
) map[string]string {
	reasons := make(map[string]string)

	for _, wan := range m.cfg.WANs {
		if wan.Tunnel == nil && !wan.requiresBGP() {
			continue
		}

		reason := m.tunnelPathReason(wan, current, health, translations)
		if reason == "" && wan.requiresBGP() {
			reason = bgpReason(m.bgpSessionStates(wan))
		}

		if reason == "" && wan.Tunnel != nil {
			reason = tunnelProbeReason(health.State(wan.Key()))
		}

		if reason == "" {
			continue
		}

		reasons[wan.Key()] = reason
		current[wan.Key()] = current[wan.Key()].withoutV6()
	}

	return reasons
}

func (m *Module) tunnelPathReason(
	wan WAN,
	current gateways,
	health netstate.HealthStates,
	translations map[string]wanstate.MemberTranslation,
) string {
	if wan.Tunnel == nil {
		return ""
	}

	underlay, found := tunnelUnderlay(m.cfg, wan)
	switch {
	case !m.tunnelLinkApplied(wan):
		return reasonTunnelLinkAbsent
	case !found || !gatewayReady(
		underlay,
		current[underlay.Key()],
		health,
		translations[underlay.Key()],
		familyV4,
	):
		return reasonUnderlayNotReady
	case !m.endpointRouteInstalled(wan):
		return reasonEndpointRouteAbsent
	}

	return ""
}

func tunnelProbeReason(state string) string {
	if state == netstate.HealthStateUnhealthy {
		return reasonProbeFailed
	}

	if state != netstate.HealthStateHealthy {
		return reasonProbePending
	}

	return ""
}

func (m *Module) endpointRouteInstalled(wan WAN) bool {
	_, installed := m.endpointRoutes[wan.Key()]

	return installed
}

func familyReason(
	wan WAN,
	gateways gatewaySet,
	health netstate.HealthStates,
	translation wanstate.MemberTranslation,
	family string,
	tunnelReason string,
) string {
	if !familyConfigured(wan, family) {
		return ""
	}

	gatewayKnown := gateways.V4 != ""
	translationReady := translation.V4.Ready
	if family == familyV6 {
		gatewayKnown = gateways.V6 != "" || gateways.V6Routed
		translationReady = translation.V6.Ready
		if tunnelReason != "" {
			return tunnelReason
		}
	}

	switch {
	case !netstate.HealthIsHealthy(health.State(wan.Key())):
		return reasonProbeFailed
	case !translationReady:
		return reasonTranslationNotReady
	case !gatewayKnown:
		return reasonGatewayUnavailable
	case family == familyV4 && gateways.internalV4Unavailable:
		return reasonInternalRoutesUnavailable
	}

	return ""
}
