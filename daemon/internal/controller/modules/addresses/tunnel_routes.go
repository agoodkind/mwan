package addresses

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/netif"
)

// EnsureTunnelEndpointRoute installs or updates one tunnel endpoint route
// through the address ownership journal when wan.routes reconciles a tunnel
// provider.
//
// It checks ctx cancellation before writing the route via the reconciler and
// logs a warning if writing fails. Callers outside WAN reconciliation inherit
// the same cancellation fence.
//
// For example, when 6in4 tunnel he0 uses underlay enwan0 via 192.0.2.1:
//
//   - Writes host route 198.51.100.2/32 via 192.0.2.1 into the underlay table.
//   - Records the route in the journal so removal cleans up only owned routes.
func (module *Module) EnsureTunnelEndpointRoute(
	ctx context.Context,
	log *slog.Logger,
	connectionID string,
	want netif.RouteSpec,
) error {
	var err error
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = fmt.Errorf("prepare tunnel endpoint route change: %w", ctxErr)
	} else if writeErr := module.reconciler.EnsureTunnelEndpointRoute(
		ctx,
		log,
		connectionID,
		want,
	); writeErr != nil {
		err = fmt.Errorf("write tunnel endpoint route: %w", writeErr)
	}

	if err != nil {
		log.WarnContext(
			ctx,
			"addresses: tunnel endpoint route change failed",
			"connection_id",
			connectionID,
			"err",
			err,
		)
	}

	return err
}

// ReleaseTunnelEndpointRoutes removes tunnel endpoint routes not listed in
// keep while honoring the module guard contract.
//
// It checks ctx cancellation before invoking the reconciler and wraps any
// failure returned by the route removal call.
//
// Example:
//
//	Input:  keep set without retired tunnel peer 198.51.100.10/32
//	Output: route to 198.51.100.10/32 removed from the kernel table
func (module *Module) ReleaseTunnelEndpointRoutes(
	ctx context.Context,
	log *slog.Logger,
	keep map[string]bool,
) error {
	var err error
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = fmt.Errorf("prepare tunnel endpoint route removal: %w", ctxErr)
	} else if removeErr := module.reconciler.ReleaseTunnelEndpointRoutes(
		ctx,
		log,
		keep,
	); removeErr != nil {
		err = fmt.Errorf("remove tunnel endpoint routes: %w", removeErr)
	}

	if err != nil {
		log.WarnContext(ctx, "addresses: tunnel endpoint route removal failed", "err", err)
	}

	return err
}
