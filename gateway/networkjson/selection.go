package networkjson

import (
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/gateway/firewall"
	"goodkind.io/mwan/gateway/internal/config"
)

type policyWire struct {
	Name                string   `json:"name"`
	ConnectionID        string   `json:"connection-id"`
	Protocol            string   `json:"protocol"`
	SourceAddresses     []string `json:"source-address"`
	SourcePort          uint16   `json:"source-port"`
	DestinationPort     uint16   `json:"destination-port"`
	DestinationPrefixes []string `json:"destination-prefix"`
}

func populateFirewallPolicies(cfg *firewall.Config, loaded *Config, entries []policyWire) error {
	for _, entry := range entries {
		wan := loaded.WAN[entry.ConnectionID]

		policy, err := decodeFirewallPolicy(entry, wan)
		if err != nil {
			slog.Warn("invalid steering policy", "name", entry.Name, "err", err)

			return fmt.Errorf("steering policy %q: %w", entry.Name, err)
		}

		cfg.Policies = append(cfg.Policies, policy)
	}

	return nil
}

func decodeFirewallPolicy(entry policyWire, wan config.IfMgrWANEntry) (firewall.Policy, error) {
	policy := firewall.Policy{
		Name:                entry.Name,
		ConnectionID:        entry.ConnectionID,
		ProviderInterface:   wan.Iface,
		WANFamilies:         policyWANFamilies(wan),
		Protocol:            entry.Protocol,
		SourceAddresses:     nil,
		SourcePort:          entry.SourcePort,
		DestinationPort:     entry.DestinationPort,
		DestinationPrefixes: nil,
	}
	for _, value := range entry.SourceAddresses {
		address, err := netip.ParseAddr(value)
		if err != nil {
			slog.Warn("invalid steering policy source address", "address", value, "err", err)

			return firewall.Policy{}, fmt.Errorf("source-address %q: %w", value, err)
		}

		policy.SourceAddresses = append(policy.SourceAddresses, address)
	}

	for _, value := range entry.DestinationPrefixes {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			slog.Warn("invalid steering policy destination prefix", "prefix", value, "err", err)

			return firewall.Policy{}, fmt.Errorf("destination-prefix %q: %w", value, err)
		}

		policy.DestinationPrefixes = append(policy.DestinationPrefixes, prefix.Masked())
	}

	return policy, nil
}

func policyWANFamilies(wan config.IfMgrWANEntry) []firewall.Family {
	families := []firewall.Family{}
	if wan.TranslationV4 != nil {
		families = append(families, firewall.IPv4)
	}

	if wan.TranslationV6 != nil {
		families = append(families, firewall.IPv6)
	}

	return families
}
