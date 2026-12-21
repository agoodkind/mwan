package moduleconfig

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	"goodkind.io/mwan/daemon/internal/controller/modules/autoconfiguration"
	"goodkind.io/mwan/daemon/internal/controller/modules/resolver"
	"goodkind.io/mwan/daemon/networkjson"
)

func buildResolverConfig(daemonCfg config.DaemonSection) resolver.Config {
	resolverConfig := resolver.Config{Connections: daemonCfg.Connections, StateFile: ""}
	if daemonCfg.Modules.Resolver != nil {
		resolverConfig.StateFile = daemonCfg.Modules.Resolver.StateFile
	}

	return resolverConfig
}

func buildAutoconfigurationConfig(daemonCfg config.DaemonSection) autoconfiguration.Config {
	policyConfig := autoconfiguration.Config{Connections: daemonCfg.Connections, StateFile: ""}
	if daemonCfg.Modules.Autoconfiguration != nil {
		policyConfig.StateFile = daemonCfg.Modules.Autoconfiguration.StateFile
	}

	return policyConfig
}

func buildAddressesConfig(daemonCfg config.DaemonSection) (addresses.Config, error) {
	providers := make(map[string]addresses.Provider)
	clientIDs := make(map[string][]byte)

	for _, connection := range daemonCfg.Connections {
		if provider, found := daemonCfg.WAN[connection.ID.String()]; found {
			providers[connection.ID.String()] = addresses.Provider{
				IPv4: provider.TranslationV4,
				IPv6: provider.TranslationV6,
			}
		}

		if connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		if connection.IPv4 == nil || connection.IPv4.DHCP == nil || !*connection.IPv4.DHCP {
			continue
		}

		clientID := ""
		if connection.IPv4.DHCPv4 != nil {
			clientID = connection.IPv4.DHCPv4.ClientID
		}

		decoded, err := networkjson.DecodeDHCPv4ClientID(clientID)
		if err != nil {
			slog.Warn(
				"controller: invalid DHCPv4 client ID",
				"interface",
				connection.Name,
				"err",
				err,
			)

			return addresses.Config{}, fmt.Errorf(
				"interface %s dhcpv4 client-id: %w",
				connection.Name,
				err,
			)
		}

		clientIDs[connection.ID.String()] = decoded
	}

	settings := addresses.Config{
		Connections:     daemonCfg.Connections,
		Providers:       providers,
		ClientIDs:       clientIDs,
		StateFile:       "",
		LeaseDirectory:  daemonCfg.LeaseDirectory,
		NetworkdTimeout: 0,
		StartDHCPv4:     nil,
	}
	if daemonCfg.Modules.Addresses != nil {
		settings.StateFile = daemonCfg.Modules.Addresses.StateFile
	}

	return settings, nil
}
