package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"
)

var (
	errNotIPAddress   = errors.New("not an IP address")
	errNotIPv4Address = errors.New("not an IPv4 address")
	errNotIPv6Address = errors.New("not an IPv6 address")
)

// RouteLookupResult is the selected output interface, gateway, and source
// address.
type RouteLookupResult struct {
	OIF     string
	Gateway string
	Source  string
}

// ListRules returns the current policy rules for one address family.
// It returns an error when the kernel cannot provide the rule list.
//
// Example:
//
//	rules, err := ListRules(ctx, log, "inet")
//	if err != nil {
//		return err
//	}
//	fmt.Println(len(rules))
func ListRules(ctx context.Context, log *slog.Logger, family string) ([]CurrentRule, error) {
	log = log.With("component", "rules", "op", "list", "family", family)
	rules, err := listRulesNetlink(log, family)
	if err != nil {
		log.WarnContext(ctx, "rules: list failed", "err", err)

		return nil, fmt.Errorf("list %s rules: %w", family, err)
	}

	return rules, nil
}

// ListProtocolRoutes returns routes installed with protocol in tableID for
// one address family.
// It returns an empty slice when the kernel has no matching routes.
//
// Example:
//
//	routes, err := ListProtocolRoutes(ctx, log, "inet", 100, unix.RTPROT_STATIC)
//	if err != nil {
//		return err
//	}
//	fmt.Println(len(routes))
func ListProtocolRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]CurrentRoute, error) {
	filter := &netlink.Route{Table: tableID, Protocol: netlink.RouteProtocol(protocol)}

	return listRoutesFiltered(
		ctx,
		log,
		family,
		filter,
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
		fmt.Sprintf("table-%d-protocol-%d", tableID, protocol),
	)
}

// ListTableRoutes returns all routes in tableID for one address family.
// It returns an empty slice when the kernel has no matching routes.
//
// Example:
//
//	routes, err := ListTableRoutes(ctx, log, "inet", 100)
//	if err != nil {
//		return err
//	}
//	fmt.Println(len(routes))
func ListTableRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
) ([]CurrentRoute, error) {
	filter := &netlink.Route{Table: tableID}

	return listRoutesFiltered(
		ctx,
		log,
		family,
		filter,
		netlink.RT_FILTER_TABLE,
		fmt.Sprintf("table-%d", tableID),
	)
}

func listRoutesFiltered(
	ctx context.Context,
	log *slog.Logger,
	family string,
	filter *netlink.Route,
	filterMask uint64,
	filterName string,
) ([]CurrentRoute, error) {
	log = log.With("component", "route", "op", "list", "family", family, "filter", filterName)
	startTime := realClock{}.Now()
	routes, err := listUsableRoutes(familyToNetlink(family), filter, filterMask)
	duration := realClock{}.Now().Sub(startTime)
	log.DebugContext(
		ctx,
		"route: RouteListFiltered",
		"count",
		len(routes),
		"duration_ms",
		duration.Milliseconds(),
		"err",
		err,
	)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return []CurrentRoute{}, nil
		}

		log.WarnContext(ctx, "route: RouteListFiltered failed", "err", err)

		return nil, fmt.Errorf("RouteListFiltered(%s,%s): %w", family, filterName, err)
	}

	current := make([]CurrentRoute, 0, len(routes))
	for _, route := range routes {
		converted, err := routeToCurrent(log, route)
		if err != nil {
			return nil, fmt.Errorf("routeToCurrent(%s,%s): %w", family, filterName, err)
		}

		current = append(current, *converted)
	}

	return current, nil
}

// RouteLookup resolves the kernel route for target, source, and fwmark in
// one address family during WAN routing and probe diagnostics.
//
// It returns (result, false, nil) when the kernel reports no route or an
// unreachable destination so callers can treat absence as a normal negative
// outcome. Invalid IP inputs or netlink lookup errors return a non-nil error.
//
// Example:
//
//	Input:  IPv4 route lookup for 1.1.1.1 with source 198.51.100.10
//	Output: RouteLookupResult with output interface enatt0 and gateway.
func RouteLookup(
	ctx context.Context,
	log *slog.Logger,
	family string,
	target string,
	source string,
	fwmark uint32,
) (RouteLookupResult, bool, error) {
	targetIP, err := parseFamilyIP(family, target)
	if err != nil {
		return RouteLookupResult{}, false, fmt.Errorf("target: %w", err)
	}

	sourceIP, err := parseFamilyIP(family, source)
	if err != nil {
		return RouteLookupResult{}, false, fmt.Errorf("source: %w", err)
	}

	startTime := realClock{}.Now()
	routes, err := netlink.RouteGetWithOptions(
		targetIP,
		&netlink.RouteGetOptions{
			Iif:      "",
			IifIndex: 0,
			Oif:      "",
			OifIndex: 0,
			VrfName:  "",
			SrcAddr:  sourceIP,
			UID:      nil,
			Mark:     fwmark,
			FIBMatch: false,
		},
	)
	duration := realClock{}.Now().Sub(startTime)
	log.DebugContext(
		ctx,
		"route: RouteGetWithOptions",
		"family",
		family,
		"target",
		target,
		"source",
		source,
		"fwmark",
		fwmark,
		"count",
		len(routes),
		"duration_ms",
		duration.Milliseconds(),
		"err",
		err,
	)
	if err != nil {
		if isNoRouteError(err) {
			return RouteLookupResult{OIF: "", Gateway: "", Source: ""}, false, nil
		}

		log.WarnContext(ctx, "route: RouteGetWithOptions failed", "err", err)

		return RouteLookupResult{}, false, fmt.Errorf(
			"RouteGetWithOptions(%s,%s,mark=%d): %w",
			target,
			source,
			fwmark,
			err,
		)
	}

	if len(routes) == 0 {
		return RouteLookupResult{OIF: "", Gateway: "", Source: ""}, false, nil
	}

	result, err := routeLookupResult(log, routes[0], source)
	if err != nil {
		return RouteLookupResult{}, false, err
	}

	return result, true, nil
}

// isNoRouteError reports whether err is the kernel telling us there is no route
// to the target, rather than an operational failure.
func isNoRouteError(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN)
}

func parseFamilyIP(family string, rawIP string) (net.IP, error) {
	parsedIP := net.ParseIP(rawIP)
	if parsedIP == nil {
		slog.Warn("parse family IP failed", "ip", rawIP, "err", errNotIPAddress)

		return nil, fmt.Errorf("parse %q: %w", rawIP, errNotIPAddress)
	}

	if family == tunnelEndpointRouteFamily {
		parsedIP = parsedIP.To4()
		if parsedIP == nil {
			slog.Warn("parse IPv4 address failed", "ip", rawIP, "err", errNotIPv4Address)

			return nil, fmt.Errorf("parse %q: %w", rawIP, errNotIPv4Address)
		}

		return parsedIP, nil
	}

	if family != string(httpFamilyV6) || parsedIP.To4() != nil {
		slog.Warn("parse IPv6 address failed", "ip", rawIP, "err", errNotIPv6Address)

		return nil, fmt.Errorf("parse %q: %w", rawIP, errNotIPv6Address)
	}

	return parsedIP, nil
}

func routeLookupResult(
	log *slog.Logger,
	route netlink.Route,
	requestedSource string,
) (RouteLookupResult, error) {
	linkIndex := route.LinkIndex
	gateway := route.Gw
	if len(route.MultiPath) > 0 {
		if linkIndex == 0 {
			linkIndex = route.MultiPath[0].LinkIndex
		}

		if gateway == nil {
			gateway = route.MultiPath[0].Gw
		}
	}

	oif := ""
	if linkIndex != 0 {
		link, err := netlink.LinkByIndex(linkIndex)
		if err != nil {
			log.Warn("route: LinkByIndex failed", "index", linkIndex, "err", err)

			return RouteLookupResult{}, fmt.Errorf("LinkByIndex(%d): %w", linkIndex, err)
		}

		oif = link.Attrs().Name
	}

	source := requestedSource
	if route.Src != nil {
		source = route.Src.String()
	}

	gatewayString := ""
	if gateway != nil {
		gatewayString = gateway.String()
	}

	return RouteLookupResult{OIF: oif, Gateway: gatewayString, Source: source}, nil
}
