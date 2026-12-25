package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/config"
)

var (
	errPolicyInvalidCommunity      = errors.New("invalid community")
	errPolicyInvalidLargeCommunity = errors.New("invalid large-community")
	errPolicyDSCPOutOfRange        = errors.New("dscp must be between 0 and 63")
)

type policyWire struct {
	Name                string   `json:"name"`
	ConnectionID        string   `json:"connection-id"`
	Protocol            string   `json:"protocol"`
	SourceAddresses     []string `json:"source-address"`
	SourcePort          uint16   `json:"source-port"`
	DestinationPort     uint16   `json:"destination-port"`
	DestinationPrefixes []string `json:"destination-prefix"`
	Community           string   `json:"community"`
	LargeCommunity      string   `json:"large-community"`
	DSCP                *uint8   `json:"dscp"`
	InInterface         string   `json:"in-interface"`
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

func decodeFirewallPolicy(entry policyWire, wan config.DaemonWANEntry) (firewall.Policy, error) {
	if entry.Community != "" {
		if _, ok := bgpsession.ParseCommunity(entry.Community); !ok {
			slog.Warn("invalid steering policy community", "community", entry.Community)

			return firewall.Policy{}, fmt.Errorf(
				"%w %q",
				errPolicyInvalidCommunity,
				entry.Community,
			)
		}
	}

	if entry.LargeCommunity != "" {
		if _, ok := bgpsession.ParseLargeCommunity(entry.LargeCommunity); !ok {
			slog.Warn(
				"invalid steering policy large-community",
				"large_community",
				entry.LargeCommunity,
			)

			return firewall.Policy{}, fmt.Errorf(
				"%w %q",
				errPolicyInvalidLargeCommunity,
				entry.LargeCommunity,
			)
		}
	}

	var dscp *uint8
	if entry.DSCP != nil {
		if *entry.DSCP > maxDSCPValue {
			slog.Warn("invalid steering policy dscp", "dscp", *entry.DSCP)

			return firewall.Policy{}, fmt.Errorf("%w: %d", errPolicyDSCPOutOfRange, *entry.DSCP)
		}

		value := *entry.DSCP
		dscp = &value
	}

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
		Community:           entry.Community,
		LargeCommunity:      entry.LargeCommunity,
		DSCP:                dscp,
		InInterface:         entry.InInterface,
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

func policyWANFamilies(wan config.DaemonWANEntry) []firewall.Family {
	families := []firewall.Family{}
	if wan.TranslationV4 != nil {
		families = append(families, firewall.IPv4)
	}

	if wan.TranslationV6 != nil {
		families = append(families, firewall.IPv6)
	}

	return families
}
