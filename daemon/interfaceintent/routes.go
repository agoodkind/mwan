package interfaceintent

import (
	"errors"
	"fmt"
	"net/netip"
)

const mainRouteTableID = 254

var (
	errRouteDestNotCanonical = errors.New(
		"route destination must be a canonical same-family network prefix",
	)
	errRouteTableNotMain   = errors.New("configured routes require table-id 254")
	errRouteDestDuplicated = errors.New("is configured twice")
	errRouteGatewayInvalid = errors.New("route has invalid same-family gateway")
)

// ValidateConfiguredRoutes checks configured routes against the main-table
// routing contract before configuration loading accepts an interface.
//
// Callers pass the address family ("ipv4" or "ipv6"), the interface's route
// list, and whether a default gateway is already configured. It rejects
// non-canonical prefixes, tables other than 254, duplicate destinations, and
// gateways with a mismatched family, zone, unspecified, or multicast value.
//
// For example, a static IPv4 route to 198.51.100.0/24 via 192.0.2.1 in table
// 254 passes, while a route targeting table 100 is rejected.
func ValidateConfiguredRoutes(family string, routes []RouteIntent, defaultGateway bool) error {
	seen := make(map[netip.Prefix]bool)

	for _, route := range routes {
		destination := route.Destination
		if !destination.IsValid() || destination != destination.Masked() ||
			destination.Addr().Is4In6() ||
			destination.Addr().Is4() != (family == "ipv4") {
			return fmt.Errorf(
				"%s %w: %q",
				family,
				errRouteDestNotCanonical,
				destination,
			)
		}

		if route.TableID != mainRouteTableID {
			return fmt.Errorf("%s %w", family, errRouteTableNotMain)
		}

		if seen[destination] || destination.Bits() == 0 && defaultGateway {
			return fmt.Errorf(
				"%s route destination %s %w",
				family,
				destination,
				errRouteDestDuplicated,
			)
		}

		seen[destination] = true
		gateway := route.Gateway
		if gateway.IsValid() &&
			(gateway.Is4In6() ||
				gateway.Is4() != (family == "ipv4") ||
				gateway.IsUnspecified() ||
				gateway.IsMulticast() ||
				gateway.Zone() != "") {
			return fmt.Errorf(
				"%s %w: %s -> %q",
				family,
				errRouteGatewayInvalid,
				destination,
				gateway,
			)
		}
	}

	return nil
}
