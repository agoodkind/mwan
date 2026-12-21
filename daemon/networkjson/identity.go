package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/daemon/connectionid"
)

var (
	errInvalidConnectionID   = errors.New("invalid connection-id")
	errDuplicateConnectionID = errors.New("is shared by interfaces")
	errDuplicateMappedExtern = errors.New("static-mapping external address is already mapped")
)

func normalizeConnectionIDs(
	entries []ifaceEntry,
) (map[string]connectionid.ID, map[string]connectionid.ID, error) {
	ids := make(map[string]connectionid.ID, len(entries))
	explicit := make(map[string]connectionid.ID)

	seen := make(map[connectionid.ID]string, len(entries))
	for _, entry := range entries {
		provider := ""
		if entry.WAN != nil {
			provider = entry.WAN.Name
		}

		connID := connectionid.Resolve(entry.ConnectionID, provider, entry.Name)
		if connID == "" || strings.TrimSpace(connID.String()) != connID.String() ||
			strings.ContainsAny(connID.String(), "'\"[]/:\r\n") {
			slog.Warn(
				"networkjson: invalid connection-id",
				"interface",
				entry.Name,
				"connection_id",
				connID,
			)

			return nil, nil, fmt.Errorf(
				"interface %q: %w: %q",
				entry.Name,
				errInvalidConnectionID,
				connID,
			)
		}

		if previous, exists := seen[connID]; exists {
			slog.Warn(
				"networkjson: duplicate connection-id",
				"connection_id",
				connID,
				"first",
				previous,
				"second",
				entry.Name,
			)

			return nil, nil, fmt.Errorf(
				"connection-id %q %w %q and %q",
				connID,
				errDuplicateConnectionID,
				previous,
				entry.Name,
			)
		}

		seen[connID] = entry.Name
		ids[entry.Name] = connID
		if entry.ConnectionID != "" {
			explicit[entry.Name] = connID
		}
	}

	return ids, explicit, nil
}

func checkMappedExternals(loaded *Config, names []string) error {
	mappedBy := make(map[netip.Addr]string, len(names))
	for _, name := range names {
		policy := loaded.WAN[name].TranslationV4
		if policy == nil {
			continue
		}

		for _, mapping := range policy.StaticMappings {
			if taken, seen := mappedBy[mapping.External]; seen {
				slog.Warn(
					"networkjson: duplicate static-mapping external address",
					"provider",
					name,
					"external",
					mapping.External,
					"owner",
					taken,
				)

				return fmt.Errorf(
					"wan %s ipv4: %w: %s (mapped by wan %s)",
					name,
					errDuplicateMappedExtern,
					mapping.External,
					taken,
				)
			}

			mappedBy[mapping.External] = name
		}
	}

	return nil
}
