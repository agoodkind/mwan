//go:build linux

package netlink

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/kernel/netpolicy"
	"goodkind.io/mwan/core/netstate"
)

const ipv4UnspecifiedGateway = "0.0.0.0"

var (
	errRecordedLinkNameChanged = errors.New("recorded link name changed")
	errUnownedRouteConflict    = errors.New("conflicts with an unowned route")
)

func sameStaticRoute(route netlink.Route, value ownedStaticObject) bool {
	return routeMatchesDestination(route, value.Destination) && route.Table == unix.RT_TABLE_MAIN &&
		route.Priority == value.Metric &&
		route.Protocol == netstate.OwnedStaticRouteProtocol &&
		route.LinkIndex == value.LinkIndex &&
		route.Gw.Equal(ownedRouteGateway(value.Gateway))
}

func ownedRouteGateway(gateway string) net.IP {
	if gateway == ipv4UnspecifiedGateway || gateway == "::" {
		return nil
	}

	return net.ParseIP(gateway)
}

func routeMatchesDestination(route netlink.Route, destination string) bool {
	if destination == "" {
		if route.Dst == nil {
			return true
		}

		ones, _ := route.Dst.Mask.Size()

		return ones == 0
	}

	return route.Dst != nil && route.Dst.String() == destination
}

func (r *OwnedStaticReconciler) recordedRoute(route netlink.Route, value ownedStaticObject) bool {
	for _, old := range r.journal.Objects {
		if old.ConnectionID != value.ConnectionID || old.Family != value.Family ||
			old.Gateway == "" ||
			old.LinkIndex != value.LinkIndex ||
			old.LinkIdentity != value.LinkIdentity {
			continue
		}

		if sameStaticRoute(route, old) {
			return true
		}
	}

	return false
}

func (r *OwnedStaticReconciler) ensureRoute(value ownedStaticObject) error {
	routes, err := RouteListFiltered(
		staticFamily(value.Family),
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		slog.Warn("owned route list failed", "err", err)

		return fmt.Errorf("list main routes: %w", err)
	}

	found := false
	replace := false

	for _, route := range routes {
		if !routeMatchesDestination(route, value.Destination) || route.Priority != value.Metric {
			continue
		}

		if !r.recordedRoute(route, value) {
			if value.Destination == "" {
				slog.Warn("owned default route conflict", "metric", value.Metric)

				return fmt.Errorf(
					"default route metric %d %w",
					value.Metric,
					errUnownedRouteConflict,
				)
			}

			slog.Warn(
				"owned route conflict",
				"destination",
				value.Destination,
				"metric",
				value.Metric,
			)

			return fmt.Errorf(
				"route %s metric %d %w",
				value.Destination,
				value.Metric,
				errUnownedRouteConflict,
			)
		}

		if sameStaticRoute(route, value) {
			found = true
		} else {
			replace = true
		}
	}

	if found {
		return nil
	}

	if !r.recorded(value) {
		if err := r.reserve(value); err != nil {
			return err
		}
	}

	return writeOwnedRoute(value, replace)
}

func writeOwnedRoute(value ownedStaticObject, replace bool) error {
	route := &netlink.Route{
		LinkIndex: value.LinkIndex,
		Table:     unix.RT_TABLE_MAIN,
		Family:    staticFamily(value.Family),
		Gw:        ownedRouteGateway(value.Gateway),
		Priority:  value.Metric,
		Protocol:  netstate.OwnedStaticRouteProtocol,
	}
	if value.Gateway == ipv4UnspecifiedGateway {
		route.Scope = netlink.SCOPE_LINK
	}

	if value.Destination != "" {
		_, destination, parseErr := net.ParseCIDR(value.Destination)
		if parseErr != nil {
			slog.Warn(
				"owned route destination parse failed",
				"destination",
				value.Destination,
				"err",
				parseErr,
			)

			return fmt.Errorf("parse owned route destination %s: %w", value.Destination, parseErr)
		}

		route.Dst = destination
	}

	var writeErr error
	if replace {
		writeErr = netlink.RouteReplace(route)
	} else {
		writeErr = netlink.RouteAdd(route)
	}

	if writeErr != nil {
		slog.Warn(
			"owned route write failed",
			"destination",
			value.Destination,
			"gateway",
			value.Gateway,
			"metric",
			value.Metric,
			"err",
			writeErr,
		)

		return fmt.Errorf("write owned route: %w", writeErr)
	}

	return nil
}

func (r *OwnedStaticReconciler) pruneFamily(
	base ownedStaticObject,
	desired map[string]bool,
	retention netstate.RecordedRetention,
) error {
	old := append([]ownedStaticObject(nil), r.journal.Objects...)
	for _, value := range old {
		if value.Scope != base.Scope || value.ConnectionID != base.ConnectionID ||
			value.Family != base.Family {
			continue
		}

		matchesLink := value.LinkIndex == base.LinkIndex &&
			value.LinkIdentity == base.LinkIdentity &&
			value.LinkName == base.LinkName
		if matchesLink &&
			(desired[staticObjectKey(value)] ||
				retention.All ||
				netpolicy.RetainedPrefix(value.Prefix, retention.Prefixes)) {
			continue
		}

		if err := r.remove(value); err != nil {
			return err
		}
	}

	return nil
}

func (r *OwnedStaticReconciler) remove(value ownedStaticObject) error {
	link, err := netlink.LinkByIndex(value.LinkIndex)
	if IsLinkNotFound(err) {
		return r.forget(value)
	}

	if err != nil {
		slog.Warn("recorded link lookup failed", "connection_id", value.ConnectionID, "err", err)

		return fmt.Errorf("find recorded link: %w", err)
	}

	if !linkMatchesIdentity(link, value.LinkIndex, value.LinkIdentity) {
		return r.forget(value)
	}

	if link.Attrs().Name != value.LinkName {
		slog.Warn("recorded link name changed", "connection_id", value.ConnectionID)

		return fmt.Errorf("%w for %s", errRecordedLinkNameChanged, value.ConnectionID)
	}

	if value.Prefix != "" {
		if err := removeStaticAddress(link, value); err != nil {
			return err
		}
	} else if err := removeStaticRoute(value); err != nil {
		return err
	}

	return r.forget(value)
}

func removeStaticAddress(link netlink.Link, value ownedStaticObject) error {
	prefix, err := netip.ParsePrefix(value.Prefix)
	if err != nil {
		slog.Warn("recorded prefix parse failed", "prefix", value.Prefix, "err", err)

		return fmt.Errorf("parse recorded prefix: %w", err)
	}

	addresses, err := AddrList(link, staticFamily(value.Family))
	if err != nil {
		slog.Warn(
			"recorded address listing failed",
			"connection_id",
			value.ConnectionID,
			"err",
			err,
		)

		return fmt.Errorf("list recorded addresses: %w", err)
	}

	for _, address := range addresses {
		if !addressMatches(address, prefix) {
			continue
		}

		if err := netlink.AddrDel(link, &address); err != nil {
			slog.Warn("recorded address delete failed", "prefix", value.Prefix, "err", err)

			return fmt.Errorf("delete recorded address: %w", err)
		}
	}

	return nil
}

func removeStaticRoute(value ownedStaticObject) error {
	routes, err := RouteListFiltered(
		staticFamily(value.Family),
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		slog.Warn("recorded route listing failed", "connection_id", value.ConnectionID, "err", err)

		return fmt.Errorf("list recorded routes: %w", err)
	}

	for _, route := range routes {
		if !sameStaticRoute(route, value) {
			continue
		}

		if err := netlink.RouteDel(&route); err != nil {
			slog.Warn(
				"recorded route delete failed",
				"gateway",
				value.Gateway,
				"metric",
				value.Metric,
				"err",
				err,
			)

			return fmt.Errorf("delete recorded route: %w", err)
		}
	}

	return nil
}
