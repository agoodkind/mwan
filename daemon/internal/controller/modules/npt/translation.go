package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt/bpf"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// NPT module tracks active translation pairs and publishes verified WAN state.
// For example, it checks program attachments on the WAN and internal interfaces.

func (m *Module) reconcileTranslator(
	ctx context.Context,
	log *slog.Logger,
	pairs map[string]nptpolicy.PrefixPair,
	plan translatorPlan,
	policyErr error,
) (map[string]bool, bool, []bpf.InterfacePolicy, error) {
	ready := make(map[string]bool, len(pairs))
	if m.translator == nil {
		return ready, false, nil, nil
	}

	if policyErr != nil && plan.policies == nil {
		return ready, false, nil, policyErr
	}

	states, err := m.translator.Reconcile(plan.policies)
	if err != nil {
		log.WarnContext(ctx, "NPTv6 program reconciliation failed", "err", err)
		policyErr = errors.Join(policyErr, fmt.Errorf("reconcile NPTv6 programs: %w", err))
	} else if policyErr == nil {
		m.activePairs = maps.Clone(pairs)
	}

	internalReady := len(plan.internalIndices) != 0
	for _, index := range plan.internalIndices {
		internalReady = internalReady && attachmentsReady(states, index)
	}

	for name, index := range plan.wanIndices {
		ready[name] = internalReady && attachmentsReady(states, index)
	}

	return ready, err == nil, plan.policies, policyErr
}

func (m *Module) retainCurrentTranslation(wan WAN, plan *translationPlan) {
	m.markDesiredEdges(plan.addresses, wan, "")
	previous := m.activeRules[wan.Key()]
	plan.rules[wan.Key()] = previous
	plan.ruleset.add(previous)
	if pair, hasPair := m.activePairs[wan.Key()]; hasPair {
		plan.pairs[wan.Key()] = pair
		plan.external[wan.Key()] = pair.External
	}
}

func attachmentsReady(states []bpf.AttachmentState, index int) bool {
	if index == 0 {
		return false
	}

	ingress := false
	egress := false

	for _, state := range states {
		if state.IfIndex != index || !state.Ready {
			continue
		}

		if state.Direction == bpf.Ingress {
			ingress = true
		}

		if state.Direction == bpf.Egress {
			egress = true
		}
	}

	return ingress && egress
}

// Native readiness requires verified nft absence even after an apply fails.
func (m *Module) publishLiveState(
	ctx context.Context,
	log *slog.Logger,
	delegated map[string]netip.Prefix,
	desired desiredRules,
	applied bool,
	bpfReady map[string]bool,
	nativeReady bool,
	pairs map[string]nptpolicy.PrefixPair,
) error {
	if m.Env == nil || m.Env.LiveState == nil {
		return nil
	}

	// The intended ruleset is this pass's desired rules rendered in the
	// same text form the inspector renders live rules, so the served
	// intent and any live listing read alike.
	m.Env.LiveState.SetIntendedRuleset(renderIntended(desired))
	rendered, inspectErr := RenderTable(ctx, log)
	if inspectErr != nil {
		log.WarnContext(ctx, "npt: kernel read-back for the surface failed", "err", inspectErr)
	}

	members := make(map[string]wanstate.MemberTranslation, len(m.cfg.WANs))
	verifiedPairs := make(map[string]nptpolicy.PrefixPair, len(pairs))
	var readbackErr error

	for _, wan := range m.cfg.WANs {
		var member wanstate.MemberTranslation
		member.V4 = m.ipv4Status(ctx, wan)

		rulesMatch := rendered.matchesMappingRules(wan.Iface, desired)
		applyVerified := applied && inspectErr == nil
		mappingReady := applyVerified && rulesMatch
		if _, present := pairs[wan.Key()]; present && applyVerified && !rulesMatch {
			readbackErr = errors.Join(
				readbackErr,
				fmt.Errorf("%s: %w", wan.Key(), errMappingReadback),
			)
		}

		member.V6 = ipv6TranslationReadiness(
			wan,
			delegated[wan.Key()],
			mappingReady,
			bpfReady[wan.Key()],
			nativeReady && inspectErr == nil && rendered.interfaceAbsent(wan.Iface),
		)
		m.updateMasqueradeReadiness(
			wan,
			&member.V6,
			rendered,
			applied && inspectErr == nil && nativeReady,
		)
		if pair, found := pairs[wan.Key()]; found && member.V6.Ready {
			if pair.Internal == member.V6.InternalPrefix &&
				pair.External == member.V6.ExternalPrefix {
				verifiedPairs[wan.Key()] = pair
			} else {
				member.V6.Ready = false
				member.V6.Reason = "NPT prefixes differ from the verified policy"
			}
		}

		members[wan.Key()] = member
	}

	if m.Env.LiveState.SetNPTTranslation(members, verifiedPairs) && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile("NPT translation readiness changed")
	}

	if inspectErr != nil {
		return fmt.Errorf("verify IPv6 translation rules: %w", inspectErr)
	}

	return readbackErr
}

var errMappingReadback = errors.New("IPv6 address mapping rules differ from the verified ruleset")

func (m *Module) ipv4Status(ctx context.Context, wan WAN) wanstate.FamilyTranslation {
	if wan.TranslationV4 == nil {
		var empty wanstate.FamilyTranslation

		return empty
	}

	status := IPv4TranslationReadiness(ctx, wan, netip.Prefix{})

	for _, network := range m.cfg.InternalNetworksV4 {
		internal, _ := netip.ParsePrefix(network)

		status = IPv4TranslationReadiness(ctx, wan, internal)
		if !status.Ready {
			break
		}
	}

	if wan.Owned && (m.Env.OwnedAddresses == nil || !m.Env.OwnedAddresses.FamilyReady(
		wan.Key(),
		"ipv4",
	)) {
		status.Ready = false
		status.Reason = "MWAN-owned IPv4 addresses are not verified"
	}

	return status
}

func isMasquerade(wan WAN) bool {
	return wan.Translation != nil && wan.Translation.Mode == config.TranslationMasquerade
}

func addMasqueradeRules(wan WAN, desired *desiredRules, rules map[string][]natRule) bool {
	rules[wan.Key()] = nil
	if !isMasquerade(wan) {
		return false
	}

	rules[wan.Key()] = []natRule{masqueradeRule(wan.Iface)}
	desired.add(rules[wan.Key()])

	return true
}

func masqueradeRule(iface string) natRule {
	return natRule{
		Chain:  chainPostrouting,
		Iface:  iface,
		Match:  netip.MustParsePrefix("::/0"),
		Op:     opMasquerade,
		ToAddr: netip.Addr{},
		ToPfx:  netip.Prefix{},
	}
}

func (m *Module) updateMasqueradeReadiness(
	wan WAN,
	state *wanstate.FamilyTranslation,
	rendered RenderedTable,
	verified bool,
) {
	if !isMasquerade(wan) {
		return
	}

	expected := formatRule(masqueradeRule(wan.Iface))
	state.Ready = verified && slices.Contains(rendered.Postrouting, expected)
	if !state.Ready {
		state.Reason = "IPv6 masquerade is not verified"
	}

	if wan.Owned &&
		(m.Env.OwnedAddresses == nil || !m.Env.OwnedAddresses.FamilyReady(wan.Key(), "ipv6")) {
		state.Ready = false
		state.Reason = "MWAN-owned IPv6 addresses are not verified"
	}
}

func ipv6TranslationReadiness(
	wan WAN,
	external netip.Prefix,
	kernelReady bool,
	bpfReady bool,
	nativeReady bool,
) wanstate.FamilyTranslation {
	var result wanstate.FamilyTranslation
	if wan.Translation == nil {
		return result
	}

	result.Mode = string(wan.Translation.Mode)
	if wan.Translation.Mode == config.TranslationNative {
		result.Ready = nativeReady
		if !nativeReady {
			result.Reason = "stale IPv6 translation cleanup is unverified"
		}

		return result
	}

	if wan.Translation.NPT == nil {
		return result
	}

	result.InternalPrefix = wan.Translation.NPT.InternalPrefix
	result.ExternalPrefix = external
	result.Ready = kernelReady && bpfReady
	if !result.Ready {
		result.Reason = "required IPv6 translation is unavailable"
	}

	return result
}
