package networkjson

import (
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/config"
)

func claimNPTAddresses(
	connection interfaceintent.Connection,
	policy *config.NPTv6Translation,
	add func(interfaceintent.Claim) error,
) error {
	writer := interfaceintent.WriterNPT
	if connection.Owner == interfaceintent.OwnerMWAN {
		writer = interfaceintent.WriterMWANAddress
	}

	seen := make(map[string]bool, len(policy.AddressMappings))
	for _, mapping := range policy.AddressMappings {
		if mapping.Delivery != interfaceintent.DeliveryLocal {
			continue
		}

		external, err := mapping.ResolveExternal(policy.ExternalPrefix)
		if err != nil {
			slog.Warn(
				"networkjson: IPv6 address claim rejected",
				"connection",
				connection.ID,
				"err",
				err,
			)

			return fmt.Errorf("address-mapping %q: %w", mapping.Name, err)
		}

		if external.IsValid() && usesStaticIPv6Address(connection, external) {
			continue
		}

		key := "external-host/" + mapping.ExternalHost.String()
		if external.IsValid() {
			key = netip.PrefixFrom(external, external.BitLen()).String()
		}

		if seen[key] {
			continue
		}

		seen[key] = true
		if err := add(interfaceintent.Claim{
			ConnectionID: connection.ID,
			Kind:         interfaceintent.ResourceNPTExternalAddress,
			Family:       string(FamilyIPv6),
			Key:          connection.Name + "/" + key,
			Writer:       writer,
		}); err != nil {
			return err
		}
	}

	return nil
}

func usesStaticIPv6Address(connection interfaceintent.Connection, external netip.Addr) bool {
	if connection.IPv6 == nil {
		return false
	}

	for _, address := range connection.IPv6.Addresses {
		if address.Purpose == interfaceintent.PurposeLocal && address.Prefix.Addr() == external {
			return true
		}
	}

	return false
}
