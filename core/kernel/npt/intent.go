package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/nptv6"
)

type translationPlan struct {
	ruleset   DesiredRules
	missing   map[string]bool
	external  map[string]netip.Prefix
	pairs     map[string]nptv6.PrefixPair
	rules     map[string][]NATRule
	addresses map[controller.NPTEdgeRecord]bool
	mappings  map[string][]resolvedAddressMapping
}

var errAddressesNotApplied = errors.New(
	"IPv6 addresses are not ready to replace the current translation",
)

func (m *Module) selectTranslation(ctx context.Context, log *slog.Logger) (translationPlan, error) {
	count := len(m.cfg.WANs)
	plan := translationPlan{
		ruleset:   DesiredRules{Prerouting: nil, Postrouting: nil},
		missing:   make(map[string]bool, count),
		external:  make(map[string]netip.Prefix, count),
		pairs:     make(map[string]nptv6.PrefixPair, count),
		rules:     make(map[string][]NATRule, count),
		addresses: make(map[controller.NPTEdgeRecord]bool),
		mappings:  make(map[string][]resolvedAddressMapping, count),
	}
	var reconcileErr error

	for _, wan := range m.cfg.WANs {
		if addMasqueradeRules(wan, &plan.ruleset, plan.rules) {
			continue
		}

		if m.addressesNotApplied(wan) {
			m.retainCurrentTranslation(wan, &plan)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf("npt: %s: %w", wan.Key(), errAddressesNotApplied),
			)

			continue
		}

		built, present, err := m.buildWANDesired(ctx, log, wan)
		if err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
			plan.missing[wan.Iface] = true

			continue
		}

		if !present {
			if wan.expectsDelegation() {
				m.markRecoveringEdges(plan.addresses, wan)
				plan.missing[wan.Iface] = true
			}

			continue
		}

		if err := m.ensureMappingAddresses(
			ctx,
			log,
			wan,
			built.mappings,
			plan.addresses,
		); err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
			if errors.Is(err, controller.ErrOwnedLinkPending) {
				m.retainCurrentTranslation(wan, &plan)

				continue
			}

			plan.missing[wan.Iface] = true

			continue
		}

		plan.external[wan.Key()] = built.externalPrefix
		plan.pairs[wan.Key()] = built.pair
		plan.mappings[wan.Key()] = built.mappings
		plan.rules[wan.Key()] = built.rules
		plan.ruleset.add(built.rules)
	}

	return plan, reconcileErr
}
