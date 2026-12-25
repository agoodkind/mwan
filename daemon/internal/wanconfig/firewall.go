package wanconfig

import "goodkind.io/mwan/daemon/firewall"

func firewallItems(g Gateway) []Item {
	cfg := g.Firewall
	if !cfg.Enabled {
		return nil
	}

	managementInterface := cfg.ManagementInterface
	managementServices := cfg.ManagementServices
	if cfg.HostBaseline != nil {
		managementInterface = cfg.HostBaseline.ManagementInterface
		managementServices = cfg.HostBaseline.ManagementServices
	}

	base := steeringGroupPath + "/firewall"
	var items []Item
	if managementInterface != "" {
		items = append(
			items,
			Item{Path: base + "/management-interface", Value: managementInterface},
		)
	}

	for _, service := range managementServices {
		path := base + "/management-service[protocol='" + service.Protocol +
			"'][port='" + uintValue(uint64(service.Port)) + "']"
		items = append(items, Item{Path: path, Value: ""})

		for _, source := range service.Sources {
			items = append(items, Item{Path: path + "/allowed-source", Value: source.String()})
		}
	}

	return items
}

func policyItems(policies []firewall.Policy) []Item {
	var items []Item

	for _, policy := range policies {
		path := steeringGroupPath + "/policy[name='" + policy.Name + "']"
		items = append(items, Item{Path: path + "/connection-id", Value: policy.ConnectionID})
		if policy.Protocol != "" {
			items = append(items, Item{Path: path + "/protocol", Value: policy.Protocol})
		}

		if policy.SourcePort != 0 {
			items = append(
				items,
				Item{Path: path + "/source-port", Value: uintValue(uint64(policy.SourcePort))},
			)
		}

		if policy.DestinationPort != 0 {
			items = append(
				items,
				Item{
					Path:  path + "/destination-port",
					Value: uintValue(uint64(policy.DestinationPort)),
				},
			)
		}

		for _, address := range policy.SourceAddresses {
			items = append(items, Item{Path: path + "/source-address", Value: address.String()})
		}

		for _, prefix := range policy.DestinationPrefixes {
			items = append(items, Item{Path: path + "/destination-prefix", Value: prefix.String()})
		}

		if policy.Community != "" {
			items = append(items, Item{Path: path + "/community", Value: policy.Community})
		}

		if policy.LargeCommunity != "" {
			items = append(
				items,
				Item{Path: path + "/large-community", Value: policy.LargeCommunity},
			)
		}

		if policy.DSCP != nil {
			items = append(
				items,
				Item{Path: path + "/dscp", Value: uintValue(uint64(*policy.DSCP))},
			)
		}

		if policy.InInterface != "" {
			items = append(items, Item{Path: path + "/in-interface", Value: policy.InInterface})
		}
	}

	return items
}
