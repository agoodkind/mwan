package addresses

import (
	"context"
	"errors"
	"fmt"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
)

var errOwnedLinksRequired = errors.New(
	"addresses: links module is required for owned address families",
)

// Reconfigure updates address intent for reconciliation. Removing a WAN
// cancels its DHCP clients after network configuration applies successfully.
//
// A configuration that removes isp-a keeps its clients while mwan writes
// networkd settings. Its next reconcile then cancels both DHCP clients.
//
//	Failed networkd write  isp-a clients continue
//	Successful reload      isp-a clients stop after reconciliation
func (module *Module) Reconfigure(ctx context.Context, config controller.ModuleConfig) error {
	settings, ok := config.(Config)
	if !ok {
		module.Log.WarnContext(ctx, "invalid address settings", "err", controller.ErrReloadSettings)

		return fmt.Errorf("%w: addresses received %T", controller.ErrReloadSettings, config)
	}

	if settings.StateFile != module.stateFile || settings.LeaseDirectory != module.leaseDirectory {
		module.Log.WarnContext(ctx, "address journal paths require restart")

		return fmt.Errorf(
			"%w: addresses journal paths require a restart",
			controller.ErrReloadSettings,
		)
	}

	if err := validateDHCPv4ClientIDs(settings); err != nil {
		return err
	}

	if err := validateOwnedLinks(settings.Connections, module.Env); err != nil {
		return err
	}

	module.reconcileMu.Lock()
	defer module.reconcileMu.Unlock()
	module.Lock()
	defer module.Unlock()

	module.connections = settings.Connections
	module.providers = settings.Providers
	module.clientIDs = settings.ClientIDs

	module.Log.DebugContext(ctx, "addresses: updated WAN connection settings")

	return nil
}

func validateOwnedLinks(connections []interfaceintent.Connection, env *controller.Env) error {
	for _, connection := range connections {
		if connection.Owner == interfaceintent.OwnerMWAN &&
			(connection.IPv4 != nil || connection.IPv6 != nil) &&
			env.OwnedLinks == nil {
			return errOwnedLinksRequired
		}
	}

	return nil
}

func (module *Module) connectionIntent() ([]interfaceintent.Connection, map[string]Provider) {
	module.Lock()
	defer module.Unlock()

	return module.connections, module.providers
}

func (module *Module) stopRemovedClients() {
	owned := make(map[string]bool, len(module.connections))
	for _, connection := range module.connections {
		if connection.Owner == interfaceintent.OwnerMWAN {
			owned[connection.ID.String()] = true
		}
	}

	module.sessionMu.Lock()
	defer module.sessionMu.Unlock()

	for id, session := range module.sessions {
		if !owned[id] {
			session.cancel()
			delete(module.sessions, id)
		}
	}

	for id, session := range module.dhcpv6Sessions {
		if !owned[id] {
			session.cancel()
			module.Env.Delegations.Delete(session.ready.Name)
			delete(module.dhcpv6Sessions, id)
		}
	}
}
