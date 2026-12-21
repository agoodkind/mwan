package controller

// Role modules run in reconciliation order. When a WAN gateway uses OVS,
// the role retains host services and inserts OVS immediately after health.
//
//	health verdict -> OVS installs matching conditional flows and group buckets

import (
	"errors"
	"fmt"
	"log/slog"
)

const wanRoutesModule = "wan.routes"

var errUnknownRole = errors.New("unknown controller role")

// The daemon reconciles modules in the order listed for each role.
var roleModules = map[string][]string{
	"wan": {
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		// The WAN route module uses the results of the health and NPT checks.
		"health",
		"firewall",
		"npt",
		wanRoutesModule,
		"bgp_sessions",
		// The WAN route module installs policy rules before steering sets packet marks.
		"steering",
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

// ModulesForOVS selects the reconciliation-ordered module list for an OVS
// gateway role during moduleconfig.Build and Controller.New.
//
// Compared to ModulesForRole, it omits npt, steering, and wan.routes and
// inserts ovs immediately after health so OpenFlow group updates read fresh
// probe verdicts. It returns an error wrapping errUnknownRole for unsupported
// roles.
//
// Example:
//
//	Linux dataplane: health, firewall, npt, wan.routes, steering
//	OVS dataplane:   health, ovs, firewall, bgp_sessions
func ModulesForOVS(role string) ([]string, error) {
	names, err := modulesForRole(role)
	if err != nil {
		return nil, err
	}

	var active []string

	for _, name := range names {
		if name == "npt" || name == "steering" || name == wanRoutesModule {
			continue
		}

		active = append(active, name)
		if name == "health" {
			active = append(active, "ovs")
		}
	}

	return active, nil
}

// ModulesForRole returns module identifiers in reconciliation order.
//
// Controller calls this helper when building a Linux dataplane role so each
// module initializes and reconciles after its dependencies.
//
// Example:
//
//	Input:  role "wan" during gateway startup
//	Output: ordered slice starting with "links" and ending with "steering"
func ModulesForRole(role string) ([]string, error) {
	return modulesForRole(role)
}

func (cfg Config) moduleNames() ([]string, error) {
	if cfg.Dataplane != nil {
		base, err := modulesForRole(cfg.Role)
		if err != nil {
			return nil, err
		}

		return cfg.Dataplane.ModuleNames(base), nil
	}

	if _, selected := cfg.ModuleConfigs["ovs"]; selected {
		return ModulesForOVS(cfg.Role)
	}

	return modulesForRole(cfg.Role)
}

// KnownRoles returns each registered controller role.
//
// It iterates roleModules to list every role name accepted during daemon
// startup validation without hardcoding role names at call sites.
//
// Example:
//
//	Input:  startup check on an edge router configuration
//	Output: slice containing all registered role names such as "gateway"
func KnownRoles() []string {
	out := make([]string, 0, len(roleModules))
	for k := range roleModules {
		out = append(out, k)
	}

	return out
}
