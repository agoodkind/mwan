package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/daemon/interfaceintent"
)

const (
	defaultMainTableID     uint32 = 254
	defaultIPv6RouteMetric uint32 = 1024
	addressFamilyMapCap           = 2
)

var (
	errRouteDestInvalid = errors.New(
		"route destination must be a canonical same-family network prefix",
	)
	errRouteGatewayInvalid = errors.New("route has invalid same-family gateway")
	errRouteGatewayConf    = errors.New("configured route conflicts with gateway")
)

func buildIntentRoutes(
	name string,
	family string,
	routes []routeWire,
	defaultGateway bool,
) ([]interfaceintent.RouteIntent, error) {
	var built []interfaceintent.RouteIntent

	for _, route := range routes {
		destination, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			return built, fmt.Errorf(
				"interface %s: %s %w: %q",
				name,
				family,
				errRouteDestInvalid,
				route.Destination,
			)
		}

		table := defaultMainTableID
		if route.TableID != nil {
			table = *route.TableID
		}

		gateway := netip.Addr{}
		if route.Gateway != "" {
			gateway, err = netip.ParseAddr(route.Gateway)
			if err != nil {
				return built, fmt.Errorf(
					"interface %s: %s %w: %s -> %q",
					name,
					family,
					errRouteGatewayInvalid,
					destination,
					route.Gateway,
				)
			}
		}

		built = append(
			built,
			interfaceintent.RouteIntent{
				Destination: destination,
				Gateway:     gateway,
				TableID:     table,
				Metric:      route.Metric,
			},
		)
	}

	if err := interfaceintent.ValidateConfiguredRoutes(family, built, defaultGateway); err != nil {
		slog.Error(
			"networkjson: configured route invalid",
			"interface",
			name,
			"family",
			family,
			"err",
			err,
		)

		return built, fmt.Errorf("interface %s: %w", name, err)
	}

	return built, nil
}

func mainRouteMetric(family string, metric uint32) uint32 {
	if family == "ipv6" && metric == 0 {
		return defaultIPv6RouteMetric
	}

	return metric
}

func validateConfiguredGatewayClaims(connections []interfaceintent.Connection) error {
	gateways := gatewayRouteSlots(connections)
	for _, connection := range connections {
		for name, family := range routeClaimFamilies(connection) {
			for _, route := range family.Routes {
				if route.Destination.Bits() != 0 {
					continue
				}

				key := fmt.Sprintf("%s/main/default/%d", name, mainRouteMetric(name, route.Metric))
				if prior, exists := gateways[key]; exists {
					slog.Warn(
						"networkjson: configured gateway route conflict",
						"key",
						key,
						"interface",
						connection.Name,
						"prior",
						prior,
					)

					return fmt.Errorf(
						"%w: %s on %s conflicts with %s",
						errRouteGatewayConf,
						key,
						connection.Name,
						prior,
					)
				}
			}
		}
	}

	return nil
}

func gatewayRouteSlots(connections []interfaceintent.Connection) map[string]string {
	slots := make(map[string]string)

	for _, connection := range connections {
		for name, family := range routeClaimFamilies(connection) {
			if !family.Gateway.IsValid() {
				continue
			}

			metric := uint32(0)
			if family.RouteMetric != nil {
				metric = *family.RouteMetric
			}

			key := fmt.Sprintf("%s/main/default/%d", name, mainRouteMetric(name, metric))
			slots[key] = connection.Name
		}
	}

	return slots
}

func routeClaimFamilies(connection interfaceintent.Connection) map[string]interfaceintent.Family {
	families := make(map[string]interfaceintent.Family, addressFamilyMapCap)
	if connection.IPv4 != nil {
		families["ipv4"] = connection.IPv4.Family
	}

	if connection.IPv6 != nil {
		families["ipv6"] = connection.IPv6.Family
	}

	return families
}
