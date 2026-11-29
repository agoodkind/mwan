package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ifmgr/modules/npt/bpf"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/nptpolicy"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

// NPT module tracks active translation pairs and publishes verified WAN state.
// For example, it checks program attachments on the WAN and internal interfaces.

func (m *Module) reconcileTranslator(
	ctx context.Context,
	log *slog.Logger,
	pairs map[string]nptpolicy.PrefixPair,
) (map[string]bool, bool, []bpf.InterfacePolicy, error) {
	ready := make(map[string]bool, len(pairs))
	if m.translator == nil {
		return ready, false, nil, nil
	}

	policies, ifIndexes, internalIndex, policyErr := m.interfacePolicies(ctx, log, pairs)
	states, err := m.translator.Reconcile(policies)
	if err != nil {
		log.WarnContext(ctx, "NPTv6 program reconciliation failed", "err", err)
		policyErr = errors.Join(policyErr, fmt.Errorf("reconcile NPTv6 programs: %w", err))
	} else if policyErr == nil {
		m.activePairs = maps.Clone(pairs)
	}

	internalReady := attachmentsReady(states, internalIndex)

	for name, index := range ifIndexes {
		ready[name] = internalReady && attachmentsReady(states, index)
	}

	return ready, err == nil, policies, policyErr
}

func (m *Module) retainCurrentTranslation(
	wan WAN,
	desiredEdges map[ifmgr.NPTEdgeRecord]bool,
	desired *desiredRules,
	rules map[string][]natRule,
	pairs map[string]nptpolicy.PrefixPair,
	delegated map[string]netip.Prefix,
) {
	m.markDesiredEdges(desiredEdges, wan, "")
	previous := m.activeRules[wan.Key()]
	rules[wan.Key()] = previous
	desired.add(previous)
	if pair, hasPair := m.activePairs[wan.Key()]; hasPair {
		pairs[wan.Key()] = pair
		delegated[wan.Key()] = pair.External
	}
}

func (m *Module) rememberLocal(iface string, addresses []netip.Addr) {
	if m.previousLocal == nil {
		m.previousLocal = make(map[string]map[netip.Addr]bool)
	}

	if m.previousLocal[iface] == nil {
		m.previousLocal[iface] = make(map[netip.Addr]bool)
	}

	for _, address := range addresses {
		m.previousLocal[iface][address] = true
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
) {
	if m.Env == nil || m.Env.LiveState == nil {
		return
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

	internalV4, internalV4Err := netip.ParsePrefix(m.cfg.InternalNetV4)
	for _, wan := range m.cfg.WANs {
		var member wanstate.MemberTranslation
		if wan.TranslationV4 != nil {
			member.V4 = IPv4TranslationReadiness(ctx, wan, internalV4)
			if internalV4Err != nil && wan.TranslationV4.Mode == config.TranslationNAPT44 {
				member.V4.Ready = false
				member.V4.Reason = "internal IPv4 source network is unavailable"
			}

			if wan.Owned &&
				(m.Env.OwnedAddresses == nil || !m.Env.OwnedAddresses.FamilyReady(
					wan.Key(),
					"ipv4",
				)) {
				member.V4.Ready = false
				member.V4.Reason = "MWAN-owned IPv4 addresses are not verified"
			}
		}

		member.V6 = ipv6TranslationReadiness(
			wan,
			delegated[wan.Key()],
			applied && rendered.HasInterface(wan.Iface),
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

// extraGlobal128s separates current local IA_NA addresses from addresses that
// require reverse DNAT. Legacy WANs retain the global /128 classification.
func (m *Module) extraGlobal128s(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
	pd1 netip.Addr,
	finalized bool,
) ([]netip.Addr, []netip.Addr, error) {
	addrs, err := m.listAddrs(ctx, log, wan.Iface)
	if err != nil {
		return nil, nil, err
	}

	localAssignments := m.localAssignmentSet(wan)
	forward := make([]netip.Addr, 0, len(addrs))
	local := make([]netip.Addr, 0, len(localAssignments))

	for _, current := range addrs {
		addr, eligible := global128Address(current, pd1)
		if !eligible {
			continue
		}

		if m.journaledEdge(wan.Iface, addr) {
			continue
		}

		if localAssignments[addr] {
			local = append(local, addr)

			continue
		}

		forward = append(forward, addr)
	}

	if finalized && wan.Owned {
		if m.previousLocal == nil {
			m.previousLocal = make(map[string]map[netip.Addr]bool)
		}

		m.previousLocal[wan.Iface] = make(map[netip.Addr]bool, len(local))
		for _, address := range local {
			m.previousLocal[wan.Iface][address] = true
		}
	}

	return forward, local, nil
}

func (m *Module) localAssignmentSet(wan WAN) map[netip.Addr]bool {
	local := make(map[netip.Addr]bool)

	for address := range m.previousLocal[wan.Iface] {
		local[address] = true
	}

	if !wan.Owned || m.Env == nil || m.Env.Delegations == nil {
		return local
	}

	lease, ok := m.Env.Delegations.Get(wan.Iface)
	if !ok {
		return local
	}

	now := (clock.Real{}).Now()

	for _, address := range lease.Addresses {
		if now.Before(address.ValidUntil) {
			local[address.Address] = true
		}
	}

	return local
}

func global128Address(current netif.CurrentAddr, pd1 netip.Addr) (netip.Addr, bool) {
	if current.Family != "inet6" {
		return netip.Addr{}, false
	}

	prefix, err := netip.ParsePrefix(current.CIDR)
	if err != nil || prefix.Bits() != 128 || !prefix.Addr().IsGlobalUnicast() ||
		prefix.Addr() == pd1 {
		return netip.Addr{}, false
	}

	return prefix.Addr(), true
}
