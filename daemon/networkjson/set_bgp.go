package networkjson

import (
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/connectionid"
)

var (
	errBGPMetricTaken   = errors.New("is already taken by")
	errBGPBackupOwnConn = errors.New("is the session's own connection")
	errBGPBackupUnknown = errors.New("is not a connection ID")
)

func configuredIPv6RouteMetrics(loaded *Config) map[uint32]string {
	owners := make(map[uint32]string)

	for _, connection := range loaded.Connections {
		if connection.IPv6 == nil {
			continue
		}

		label := "a configured ipv6 route of interface " + connection.Name
		family := connection.IPv6.Family
		if family.RouteMetric != nil {
			owners[mainRouteMetric("ipv6", *family.RouteMetric)] = label
		} else if family.Gateway.IsValid() {
			owners[mainRouteMetric("ipv6", 0)] = label
		}

		for _, route := range family.Routes {
			owners[mainRouteMetric("ipv6", route.Metric)] = label
		}
	}

	return owners
}

func checkBGPSessionSet(loaded *Config, names []string) error {
	known := make(map[connectionid.ID]bool, len(loaded.Connections))
	for _, connection := range loaded.Connections {
		known[connection.ID] = true
	}

	metricOwners := configuredIPv6RouteMetrics(loaded)

	for _, name := range names {
		for _, session := range loaded.WAN[name].BGPSessions {
			label := fmt.Sprintf("wan %s bgp-session %s", name, session.Session.Name)
			metric := session.Session.RouteMetric
			if owner, taken := metricOwners[metric]; taken {
				slog.Warn(
					"networkjson: duplicate BGP route metric",
					"session",
					label,
					"metric",
					metric,
					"owner",
					owner,
				)

				return fmt.Errorf(
					"%s: route-metric %d %w %s",
					label,
					metric,
					errBGPMetricTaken,
					owner,
				)
			}

			metricOwners[metric] = label

			for prefix, backedUp := range session.BackupFor {
				for _, connID := range backedUp {
					if connID.String() == name {
						slog.Warn(
							"networkjson: BGP backup-for references own connection",
							"session",
							label,
							"prefix",
							prefix,
							"connection_id",
							connID,
						)

						return fmt.Errorf(
							"%s: export %s backup-for %s %w",
							label,
							prefix,
							connID,
							errBGPBackupOwnConn,
						)
					}

					if !known[connID] {
						slog.Warn(
							"networkjson: BGP backup-for unknown connection",
							"session",
							label,
							"prefix",
							prefix,
							"connection_id",
							connID,
						)

						return fmt.Errorf(
							"%s: export %s backup-for %s %w",
							label,
							prefix,
							connID,
							errBGPBackupUnknown,
						)
					}
				}
			}
		}
	}

	return nil
}
