package controller

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	pathDependencyStartup = "startup"
	pathReasonStartup     = "first evaluation not complete"

	roleWAN        = "wan"
	familyNameIPv4 = "ipv4"
	familyNameIPv6 = "ipv6"
)

func (c *Controller) publishStartingPaths() {
	if c.role != roleWAN || c.cfg.LiveState == nil {
		return
	}

	verdict := wanstate.PathVerdict{
		State:      wanstate.PathStarting,
		Dependency: pathDependencyStartup,
		Reason:     pathReasonStartup,
	}

	for _, connection := range c.cfg.Connections {
		if connection.Roles&interfaceintent.RoleProvider == 0 {
			continue
		}

		connID := connection.ID.String()
		if connection.IPv4 != nil {
			c.cfg.LiveState.SetPathReadiness(connID, familyNameIPv4, verdict)
		}

		if connection.IPv6 != nil {
			c.cfg.LiveState.SetPathReadiness(connID, familyNameIPv6, verdict)
		}
	}
}
