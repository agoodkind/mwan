package wanroutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

// WAN policy uses gateway, health, and translation state to select routes and rules.
// For example, an IPv6 source rule uses the current external translation prefix.

func (m *Module) translationState() map[string]wanstate.MemberTranslation {
	if m.Env == nil || m.Env.LiveState == nil {
		return nil
	}

	return m.Env.LiveState.Snapshot().Translation
}

// publishLiveState publishes eligible families and marks a provider carrying
// when either family selects its tier.
func (m *Module) publishLiveState(
	currentGateways gateways,
	health netstate.HealthStates,
	translations map[string]wanstate.MemberTranslation,
) {
	if m.Env == nil || m.Env.LiveState == nil {
		return
	}

	m.tunnelReasons = m.excludeUnreadyTunnelFamilies(currentGateways, health, translations)
	v4 := familyMembers(m.cfg, currentGateways, health, translations, familyV4)
	v6 := familyMembers(m.cfg, currentGateways, health, translations, familyV6)
	tierV4, readyV4 := netstate.ActiveTier(v4, health)
	tierV6, readyV6 := netstate.ActiveTier(v6, health)
	activeTier := tierV4
	if !readyV4 || (readyV6 && tierV6 < activeTier) {
		activeTier = tierV6
	}

	members := make(map[string]wanstate.MemberRouting, len(m.cfg.WANs))
	for _, wan := range m.cfg.WANs {
		v4Ready := familyReady(
			wan,
			currentGateways[wan.Key()],
			health,
			translations[wan.Key()],
			familyV4,
		)
		v6Ready := familyReady(
			wan,
			currentGateways[wan.Key()],
			health,
			translations[wan.Key()],
			familyV6,
		)
		selectionEnabled := config.ConnectionSelectionEnabled(wan.SelectionEnabled)
		v4Reason := familyReason(
			wan,
			currentGateways[wan.Key()],
			health,
			translations[wan.Key()],
			familyV4,
			"",
		)
		if probeReason := m.probeReasons[wan.Key()].v4; probeReason != "" &&
			familyConfigured(wan, familyV4) {
			v4Reason = probeReason
		}

		v6Reason := familyReason(
			wan,
			currentGateways[wan.Key()],
			health,
			translations[wan.Key()],
			familyV6,
			m.probeReasonV6(wan.Key()),
		)
		members[wan.Key()] = wanstate.MemberRouting{
			Carrying: selectionEnabled &&
				((readyV4 && wan.Tier == tierV4 && v4Ready) || (readyV6 && wan.Tier == tierV6 && v6Ready)),
			SelectionEnabled: selectionEnabled,
			V4Ready:          v4Ready,
			V6Ready:          v6Ready,
			V4Reason:         v4Reason,
			V6Reason:         v6Reason,
			V4Dependencies:   familyDependencies(wan, familyV4, v4Reason),
			V6Dependencies:   familyDependencies(wan, familyV6, v6Reason),
			OwnedAddresses:   slices.Clone(m.ownedAddresses[wan.Key()]),
		}
	}

	m.Env.LiveState.SetRouting(activeTier, members)
}

// catchAllCarrier selects a lone eligible provider below the family's first
// configured tier.
func catchAllCarrier(
	cfg Config,
	gateways gateways,
	health netstate.HealthStates,
	translations map[string]wanstate.MemberTranslation,
	family string,
) *WAN {
	tier, available := netstate.ActiveTier(
		familyMembers(cfg, gateways, health, translations, family),
		health,
	)
	if !available {
		return nil
	}

	lowest := tier

	for _, wan := range cfg.WANs {
		if familyConfigured(wan, family) && wan.Tier < lowest {
			lowest = wan.Tier
		}
	}

	if tier == lowest {
		return nil
	}

	var carrier *WAN

	for i := range cfg.WANs {
		wan := &cfg.WANs[i]
		if !config.ConnectionSelectionEnabled(wan.SelectionEnabled) || wan.Tier != tier ||
			!familyReady(*wan, gateways[wan.Key()], health, translations[wan.Key()], family) {
			continue
		}

		if carrier != nil {
			return nil
		}

		carrier = wan
	}

	return carrier
}

func familyMembers(
	cfg Config,
	gateways gateways,
	health netstate.HealthStates,
	translations map[string]wanstate.MemberTranslation,
	family string,
) []netstate.TierMember {
	members := make([]netstate.TierMember, 0, len(cfg.WANs))
	for _, wan := range cfg.WANs {
		if !config.ConnectionSelectionEnabled(wan.SelectionEnabled) {
			continue
		}

		if familyReady(wan, gateways[wan.Key()], health, translations[wan.Key()], family) {
			members = append(members, netstate.TierMember{Name: wan.Key(), Tier: wan.Tier})
		}
	}

	return members
}

func familyConfigured(wan WAN, family string) bool {
	if family == familyV4 {
		return wan.TranslationV4 != nil
	}

	return wan.TranslationV6 != nil
}

func familyReady(
	wan WAN,
	gateways gatewaySet,
	health netstate.HealthStates,
	translation wanstate.MemberTranslation,
	family string,
) bool {
	return (family != familyV4 || !gateways.internalV4Unavailable) &&
		gatewayReady(wan, gateways, health, translation, family)
}

// An IPv6 tunnel can still use its IPv4 underlay when a LAN route is missing.
func gatewayReady(
	wan WAN,
	gateways gatewaySet,
	health netstate.HealthStates,
	translation wanstate.MemberTranslation,
	family string,
) bool {
	if !familyConfigured(wan, family) {
		return false
	}

	return conditionsMet(
		interfaceintent.PolicyFamilyConditions(),
		wan,
		gateways,
		health,
		translation,
		family,
	)
}

// Unsupported activation conditions evaluate to false.
func conditionsMet(
	conditions []interfaceintent.PolicyCondition,
	wan WAN,
	gateways gatewaySet,
	health netstate.HealthStates,
	translation wanstate.MemberTranslation,
	family string,
) bool {
	gatewayKnown := gateways.V4 != ""
	translationReady := translation.V4.Ready
	if family == familyV6 {
		gatewayKnown = gateways.V6 != "" || gateways.V6Routed
		translationReady = translation.V6.Ready
	}

	for _, condition := range conditions {
		met := false
		switch condition {
		case interfaceintent.PolicyConditionTranslation:
			met = translationReady
		case interfaceintent.PolicyConditionGateway:
			met = gatewayKnown
		case interfaceintent.PolicyConditionHealth:
			met = netstate.HealthIsHealthy(health.State(wan.Key()))
		case interfaceintent.PolicyConditionSourcePrefix:
			met = sourcePrefixV6(wan, translation) != ""
		}

		if !met {
			return false
		}
	}

	return true
}

func appendWANRules(
	rules []netstate.DesiredRule,
	wan WAN,
	gateways gatewaySet,
	health netstate.HealthStates,
	translation wanstate.MemberTranslation,
) []netstate.DesiredRule {
	prefixTranslation, externalConfigured, external := wan.TranslationV6.PolicySource()

	provider := interfaceintent.NewPolicyProvider(
		connectionid.ID(wan.Key()),
		wan.TableID,
		wan.FwMark,
		wan.FwMarkPrio,
		wan.FromPrio,
		wan.TranslationV4 != nil,
		wan.V4Source,
		wan.TranslationV6 != nil,
		prefixTranslation,
		externalConfigured,
		external,
	)
	for _, intent := range interfaceintent.ConfiguredPolicyRules(provider) {
		family := familyV4
		if intent.Family == interfaceintent.PolicyFamilyIPv6 {
			family = familyV6
		}

		if (family == familyV4 && gateways.internalV4Unavailable) ||
			!conditionsMet(
				intent.ActivationConditions,
				wan,
				gateways,
				health,
				translation,
				family,
			) {
			continue
		}

		from := ""
		if intent.Kind == interfaceintent.PolicyRuleSource {
			// IPv6 source rules use the external prefix from translation state.
			from = wan.V4Source
			if family == familyV6 {
				from = sourcePrefixV6(wan, translation)
			}
		}

		rules = append(
			rules,
			netstate.DesiredRule{
				Family:   family,
				Priority: intent.Priority,
				From:     from,
				Mark:     intent.Mark,
				IifName:  "",
				UIDRange: "",
				Table:    "",
				TableID:  intent.TableID,
				Protocol: netstate.OwnedRuleProtocol,
			},
		)
	}

	return rules
}

func sourcePrefixV6(wan WAN, state wanstate.MemberTranslation) string {
	policy := wan.TranslationV6
	if policy == nil || policy.Mode != config.TranslationNPTv6 || policy.NPT == nil {
		return ""
	}

	if state.V6.ExternalPrefix.IsValid() {
		return state.V6.ExternalPrefix.String()
	}

	return ""
}

func (m *Module) reconcileFallbackRules(
	ctx context.Context,
	log *slog.Logger,
	rules []netstate.DesiredRule,
	currentGateways gateways,
) error {
	var reconcileErr error

	for _, family := range []string{familyV4, familyV6} {
		desired := make([]netstate.DesiredRule, 0, len(m.cfg.InternalInterfaces))

		for _, rule := range rules {
			if rule.Priority == catchAllPriority && rule.Family == family {
				desired = append(desired, rule)
			}
		}

		if len(desired) == 0 {
			continue
		}

		if err := m.backend.ReconcileRulesAtPriority(
			ctx,
			log,
			family,
			catchAllPriority,
			desired,
		); err != nil {
			for _, wan := range m.cfg.WANs {
				m.excludeRouteFamily(currentGateways, wan.TableID, family)
			}

			reconcileErr = errors.Join(reconcileErr, fmt.Errorf("reconcile fallback rule: %w", err))
		}
	}

	return reconcileErr
}

func (m *Module) removeDisabledRuleSlots(
	ctx context.Context,
	log *slog.Logger,
	cfg Config,
	rules []netstate.DesiredRule,
) error {
	desiredSlots := desiredRuleSlots(rules)
	var removeErr error

	for _, slot := range ownedRuleSlots(cfg) {
		if desiredSlots[slot] {
			continue
		}

		if err := m.backend.RemoveRuleAtPriority(ctx, log, slot.family, slot.priority); err != nil {
			removeErr = errors.Join(
				removeErr,
				fmt.Errorf(
					"remove disabled rule family=%s priority=%d: %w",
					slot.family,
					slot.priority,
					err,
				),
			)
		}
	}

	return removeErr
}

func desiredRuleSlots(rules []netstate.DesiredRule) map[ruleSlot]bool {
	slots := make(map[ruleSlot]bool, len(rules))
	for _, rule := range rules {
		slots[ruleSlot{family: rule.Family, priority: rule.Priority}] = true
	}

	return slots
}
