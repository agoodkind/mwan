package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/vishvananda/netlink"
)

// TunnelEndpointRouteProtocol identifies tunnel endpoint routes in the kernel.
const TunnelEndpointRouteProtocol = 147

const tunnelEndpointRouteFamily = "inet"

var (
	errInvalidTunnelEndpointRoute  = errors.New("invalid tunnel endpoint route")
	errTunnelEndpointRouteConflict = errors.New(
		"tunnel endpoint route conflicts with an unowned route",
	)
	errTunnelEndpointLinkRenamed = errors.New("recorded tunnel endpoint route link was renamed")
)

type ownedEndpointRoute struct {
	ConnectionID string `json:"connection_id"`
	LinkName     string `json:"link_name"`
	LinkIndex    int    `json:"link_index"`
	LinkIdentity string `json:"link_identity"`
	TableID      int    `json:"table_id"`
	Destination  string `json:"destination"`
	Gateway      string `json:"gateway"`
}

func (record ownedEndpointRoute) spec() RouteSpec {
	return RouteSpec{
		Family:   tunnelEndpointRouteFamily,
		Dest:     record.Destination,
		Via:      record.Gateway,
		Dev:      record.LinkName,
		TableID:  record.TableID,
		Metric:   0,
		Protocol: TunnelEndpointRouteProtocol,
	}
}

func (record ownedEndpointRoute) sameSlot(other ownedEndpointRoute) bool {
	return record.LinkName == other.LinkName && record.LinkIndex == other.LinkIndex &&
		record.LinkIdentity == other.LinkIdentity && record.TableID == other.TableID &&
		record.Destination == other.Destination
}

func (r *OwnedStaticReconciler) saveEndpointRoutes(next []ownedEndpointRoute) error {
	previous := r.journal.EndpointRoutes
	r.journal.EndpointRoutes = next
	if err := r.save(); err != nil {
		r.journal.EndpointRoutes = previous

		return err
	}

	return nil
}

func kernelEndpointRoutes(
	ctx context.Context,
	log *slog.Logger,
	record ownedEndpointRoute,
) ([]CurrentRoute, error) {
	routes, err := ListTableRoutes(ctx, log, tunnelEndpointRouteFamily, record.TableID)
	if err != nil {
		log.WarnContext(
			ctx,
			"tunnel endpoint route read failed",
			"table_id",
			record.TableID,
			"err",
			err,
		)

		return nil, fmt.Errorf("read tunnel endpoint route table %d: %w", record.TableID, err)
	}

	var matched []CurrentRoute

	for _, route := range routes {
		if route.Dest == record.Destination && route.Metric == 0 {
			matched = append(matched, route)
		}
	}

	return matched, nil
}

// EnsureTunnelEndpointRoute journals one IPv4 host route for a tunnel
// underlay endpoint before programming it into the kernel table.
//
// It rejects routes that do not match TunnelEndpointRouteProtocol or that
// conflict with an unowned route in the same table.
//
// Example:
//
//	Input:  tunnel endpoint 198.51.100.1/32 via 192.0.2.1 on enatt0
//	Output: pinned /32 host route installed and journaled for enatt0.
func (r *OwnedStaticReconciler) EnsureTunnelEndpointRoute(
	ctx context.Context,
	log *slog.Logger,
	connectionID string,
	want RouteSpec,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if connectionID == "" || want.Family != tunnelEndpointRouteFamily || want.Via == "" ||
		want.Metric != 0 ||
		want.Protocol != TunnelEndpointRouteProtocol {
		log.WarnContext(
			ctx,
			"invalid tunnel endpoint route",
			"connection",
			connectionID,
			"err",
			errInvalidTunnelEndpointRoute,
		)

		return fmt.Errorf(
			"%w: connection %q: %+v",
			errInvalidTunnelEndpointRoute,
			connectionID,
			want,
		)
	}

	link, err := netlink.LinkByName(want.Dev)
	if err != nil {
		log.WarnContext(ctx, "tunnel endpoint link lookup failed", "device", want.Dev, "err", err)

		return fmt.Errorf("link %q: %w", want.Dev, err)
	}

	record := ownedEndpointRoute{
		ConnectionID: connectionID,
		LinkName:     want.Dev,
		LinkIndex:    link.Attrs().Index,
		LinkIdentity: LinkOwnershipIdentity(link),
		TableID:      want.TableID,
		Destination:  want.Dest,
		Gateway:      want.Via,
	}
	next := slices.Clone(r.journal.EndpointRoutes)
	index := slices.IndexFunc(
		next,
		func(old ownedEndpointRoute) bool { return old.ConnectionID == connectionID },
	)
	if index >= 0 && !next[index].sameSlot(record) {
		if err := r.deleteEndpointRoute(ctx, log, next[index]); err != nil {
			return err
		}
	}

	current, err := kernelEndpointRoutes(ctx, log, record)
	if err != nil {
		return err
	}

	for _, route := range current {
		if route.Protocol != TunnelEndpointRouteProtocol || route.Dev != want.Dev {
			log.WarnContext(
				ctx,
				"tunnel endpoint route conflict",
				"dest",
				want.Dest,
				"table_id",
				want.TableID,
				"err",
				errTunnelEndpointRouteConflict,
			)

			return fmt.Errorf(
				"%w: %s in table %d",
				errTunnelEndpointRouteConflict,
				want.Dest,
				want.TableID,
			)
		}
	}

	if index < 0 {
		next = append(next, record)
	} else {
		next[index] = record
	}

	if !slices.Equal(next, r.journal.EndpointRoutes) {
		if err := r.saveEndpointRoutes(next); err != nil {
			return err
		}
	}

	for _, route := range current {
		if route.Via == want.Via {
			return nil
		}
	}

	return replaceTableRouteNetlink(ctx, log, want)
}

func (r *OwnedStaticReconciler) deleteEndpointRoute(
	ctx context.Context,
	log *slog.Logger,
	record ownedEndpointRoute,
) error {
	link, err := netlink.LinkByIndex(record.LinkIndex)
	if IsLinkNotFound(err) {
		return nil
	}

	if err != nil {
		log.WarnContext(
			ctx,
			"tunnel endpoint route link lookup failed",
			"connection_id",
			record.ConnectionID,
			"err",
			err,
		)

		return fmt.Errorf("find tunnel endpoint route link: %w", err)
	}

	if !LinkMatchesIdentity(link, record.LinkIndex, record.LinkIdentity) {
		return nil
	}

	if link.Attrs().Name != record.LinkName {
		log.WarnContext(
			ctx,
			"tunnel endpoint route link renamed",
			"recorded",
			record.LinkName,
			"actual",
			link.Attrs().Name,
			"err",
			errTunnelEndpointLinkRenamed,
		)

		return fmt.Errorf(
			"%w: %s to %s",
			errTunnelEndpointLinkRenamed,
			record.LinkName,
			link.Attrs().Name,
		)
	}

	for _, other := range r.journal.EndpointRoutes {
		if other != record && other.sameSlot(record) {
			return nil
		}
	}

	// The kernel route can still use the previous gateway after a crash following the journal write.
	// Route deletion matches every gateway for the table, destination, link, and protocol in the journal
	// record.
	stale := record.spec()
	stale.Via = ""

	return delTableRouteNetlink(ctx, log, stale)
}

// ReleaseTunnelEndpointRoutes deletes journaled tunnel endpoint routes for
// connections absent from keep during configuration reload or teardown.
//
// Each deletion is verified against link identity before removing the
// journal entry; any kernel or journal errors are joined and returned.
//
// Example:
//
//	Input:  tunnel sit0 removed from network.json
//	Output: pinned /32 endpoint route deleted from kernel and journal.
func (r *OwnedStaticReconciler) ReleaseTunnelEndpointRoutes(
	ctx context.Context,
	log *slog.Logger,
	keep map[string]bool,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var failures error

	for _, record := range slices.Clone(r.journal.EndpointRoutes) {
		if keep[record.ConnectionID] {
			continue
		}

		if err := r.deleteEndpointRoute(ctx, log, record); err != nil {
			failures = errors.Join(
				failures,
				fmt.Errorf(
					"delete tunnel endpoint route table=%d dest=%s: %w",
					record.TableID,
					record.Destination,
					err,
				),
			)

			continue
		}

		remaining := slices.DeleteFunc(
			slices.Clone(r.journal.EndpointRoutes),
			func(old ownedEndpointRoute) bool { return old == record },
		)
		if err := r.saveEndpointRoutes(remaining); err != nil {
			failures = errors.Join(failures, err)
		}
	}

	return failures
}
