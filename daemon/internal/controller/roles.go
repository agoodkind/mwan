package controller

// Role modules list the shared host modules in reconciliation order. Concrete
// dataplanes extend this base list with their own forwarding modules via
// Dataplane.ModuleNames.

import (
	"errors"
	"fmt"
	"log/slog"
)

const wanRoutesModule = "wan.routes"

var errUnknownRole = errors.New("unknown controller role")

// The daemon reconciles shared host modules in the order listed for each role.
// Dataplanes append or insert their forwarding modules through ModuleNames.
var roleModules = map[string][]string{
	"wan": {
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		// The WAN route module uses the results of the health and NPT checks.
		"health",
		"firewall",
		"bgp_sessions",
	},
}

func modulesForRole(role string) ([]string, error) {
	logger := slog.Default().With("component", "controller")
	names, ok := roleModules[role]
	if !ok {
		valid := make([]string, 0, len(roleModules))
		for k := range roleModules {
			valid = append(valid, k)
		}

		logger.Warn("controller: unknown role requested", "role", role, "valid", valid)

		return nil, fmt.Errorf("%w %q (valid: %v)", errUnknownRole, role, valid)
	}

	return names, nil
}

// ModulesForRole returns the shared host module identifiers for role in
// reconciliation order.
//
// Callers combine this base list with Dataplane.ModuleNames to obtain the full
// ordered module list for a kernel or OVS gateway.
//
// Example:
//
//	Input:  role "wan" during gateway startup
//	Output: ordered slice starting with "links" and ending with "bgp_sessions"
func ModulesForRole(role string) ([]string, error) {
	return modulesForRole(role)
}

func (cfg Config) moduleNames() ([]string, error) {
	base, err := modulesForRole(cfg.Role)
	if err != nil {
		return nil, err
	}

	if cfg.Dataplane != nil {
		return cfg.Dataplane.ModuleNames(base), nil
	}

	return base, nil
}

// KnownRoles returns each registered controller role.
//
// It iterates roleModules to list every role name accepted during daemon
// startup validation without hardcoding role names at call sites.
//
// Example:
//
//	Input:  startup check on an edge router configuration
//	Output: slice containing all registered role names such as "wan"
func KnownRoles() []string {
	out := make([]string, 0, len(roleModules))
	for k := range roleModules {
		out = append(out, k)
	}

	return out
}
