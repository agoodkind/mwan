package restconf

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanconfig"
	"goodkind.io/mwan/core/wanstate"
)

const (
	pendingRemovalFields          = 7
	ipv6Family                    = "ipv6"
	routeIdentityFieldCount       = 9
	observedAddressBaseFieldCount = 6
	// Linux kernel routing table and protocol identifiers.
	rtTableMain = 254
	rtProtRA    = 9
)

func ownershipLiveItems(snapshot wanstate.Snapshot, gateway wanconfig.Gateway) []Item {
	var items []Item

	for _, connection := range gateway.Connections {
		state, known := snapshot.Connections[connection.ID.String()]
		if !known {
			continue
		}

		items = append(items, connectionOwnershipItems(connection, state, snapshot)...)
	}

	items = append(items, pendingRemovalItems(snapshot.PendingRemovals)...)

	return items
}

func connectionOwnershipItems(
	connection interfaceintent.Connection,
	state wanstate.ConnectionState,
	snapshot wanstate.Snapshot,
) []Item {
	base := "/ietf-interfaces:interfaces/interface[name='" + connection.Name + "']/goodkind-mwan-steering:ownership-state"
	items := ownershipConnectionStateItems(base, state)
	items = append(
		items,
		ownershipFamilyItems(connection.Name, "ipv4", state.IPv4, state.Observation)...,
	)
	items = append(
		items,
		ownershipFamilyItems(connection.Name, ipv6Family, state.IPv6, state.Observation)...,
	)
	items = append(
		items,
		bgpSessionLiveItems(connection.Name, snapshot.BGPSessions[connection.ID.String()])...,
	)

	return items
}

func ownershipConnectionStateItems(base string, state wanstate.ConnectionState) []Item {
	var items []Item
	items = append(
		items,
		Item{Path: base + "/connection-id", Value: state.ID},
		Item{Path: base + "/configured-owner", Value: string(state.Owner)},
		Item{Path: base + "/link-state", Value: state.LinkState},
		Item{Path: base + "/observation", Value: state.Observation},
	)
	if state.ActualName != "" {
		items = append(items, Item{Path: base + "/actual-name", Value: state.ActualName})
	}

	if state.IfIndex > 0 {
		items = append(
			items,
			Item{Path: base + "/actual-index", Value: strconv.Itoa(state.IfIndex)},
		)
	}

	if !state.ObservedAt.IsZero() {
		items = append(
			items,
			Item{
				Path:  base + "/observed-at",
				Value: state.ObservedAt.UTC().Format(time.RFC3339Nano),
			},
		)
	}

	if !state.ObservationAt.IsZero() {
		items = append(
			items,
			Item{
				Path:  base + "/observation-at",
				Value: state.ObservationAt.UTC().Format(time.RFC3339Nano),
			},
		)
	}

	if state.ObservationReason != "" {
		items = append(
			items,
			Item{Path: base + "/observation-reason", Value: state.ObservationReason},
		)
	}

	if result := state.LastApply; result.Operation != "" {
		apply := base + "/last-apply"
		items = append(
			items,
			Item{Path: apply + "/operation", Value: result.Operation},
			Item{Path: apply + "/result", Value: result.Result},
		)
		if result.Dependency != "" {
			items = append(
				items,
				Item{Path: apply + "/dependency", Value: result.Dependency},
			)
		}

		if result.Reason != "" {
			items = append(items, Item{Path: apply + "/reason", Value: result.Reason})
		}

		if !result.At.IsZero() {
			items = append(
				items,
				Item{
					Path:  apply + "/at",
					Value: result.At.UTC().Format(time.RFC3339Nano),
				},
			)
		}
	}

	for _, transition := range state.Recent {
		path := base + "/recent-transition[id='" + transition.ID + "']"
		items = append(
			items,
			Item{Path: path + "/id", Value: transition.ID},
			Item{
				Path:  path + "/at",
				Value: transition.At.UTC().Format(time.RFC3339Nano),
			},
			Item{Path: path + "/family", Value: transition.Family},
			Item{Path: path + "/previous", Value: transition.Previous},
			Item{Path: path + "/current", Value: transition.Current},
			Item{Path: path + "/operation", Value: transition.Operation},
			Item{Path: path + "/dependency", Value: transition.Dependency},
			Item{Path: path + "/reason", Value: transition.Reason},
		)
	}

	return items
}

func pendingRemovalItems(pendingRemovals map[string]wanstate.PendingRemoval) []Item {
	keys := make([]string, 0, len(pendingRemovals))
	for key := range pendingRemovals {
		keys = append(keys, key)
	}

	slices.Sort(keys)
	items := make([]Item, 0, pendingRemovalFields*len(keys))

	for _, key := range keys {
		pending := pendingRemovals[key]
		base := "/ietf-interfaces:interfaces/goodkind-mwan-steering:steering-group/state/pending-removal[id='" + key + "']"
		items = append(
			items,
			Item{Path: base + "/id", Value: key},
			Item{Path: base + "/connection-id", Value: pending.ConnectionID},
			Item{Path: base + "/family", Value: pending.Family},
			Item{Path: base + "/interface", Value: pending.Name},
			Item{Path: base + "/result", Value: pending.Apply.Result},
			Item{Path: base + "/reason", Value: pending.Apply.Reason},
			Item{
				Path:  base + "/at",
				Value: pending.Apply.At.UTC().Format(time.RFC3339Nano),
			},
		)
	}

	return items
}

func ownershipFamilyItems(
	name string,
	family string,
	state wanstate.FamilyState,
	observation string,
) []Item {
	base := "/ietf-interfaces:interfaces/interface[name='" + name +
		"']/ietf-ip:" + family + "/goodkind-mwan-steering:ownership-family-state"
	items := []Item{
		{Path: base + "/acquisition", Value: state.Acquisition},
		{Path: base + "/assignment-validity", Value: state.AssignmentValid},
		{Path: base + "/lease-persistence", Value: state.LeasePersistence},
		{Path: base + "/firewall-protection", Value: state.Firewall},
		{Path: base + "/routing", Value: state.Routing},
		{Path: base + "/readiness", Value: state.Readiness},
	}
	if family == ipv6Family {
		items = append(
			items,
			Item{
				Path:  base + "/router-validity",
				Value: observedRARouterValidity(observation, state.Routes),
			},
		)
	}

	items = append(items, ownershipFamilyApplyItems(base, state.LastApply)...)
	items = append(items, pathReadinessItems(base, state.Path)...)
	items = append(items, assignmentItems(base, state.Assignments)...)
	items = append(items, observedAddressesItems(base, family, observation, state.Addresses)...)
	items = append(items, observedRoutesItems(base, state.Routes)...)

	return items
}

func assignmentItems(base string, assignments []interfaceintent.Assignment) []Item {
	items := make([]Item, 0, len(assignments))

	for _, assignment := range assignments {
		assignmentID := assignmentIdentity(assignment)
		path := base + "/assignment[id='" + assignmentID + "']"
		items = append(
			items,
			Item{Path: path + "/id", Value: assignmentID},
			Item{Path: path + "/kind", Value: string(assignment.Kind)},
			Item{Path: path + "/source", Value: assignment.Source},
			Item{Path: path + "/valid", Value: boolValue(assignment.Valid)},
		)
		if assignment.Route == nil {
			items = append(
				items,
				Item{Path: path + "/value", Value: assignment.Value.String()},
			)
		} else {
			routePath := path + "/route"
			items = append(
				items,
				Item{
					Path:  routePath + "/destination",
					Value: assignment.Route.Destination.String(),
				},
				Item{
					Path:  routePath + "/table-id",
					Value: strconv.FormatUint(uint64(assignment.Route.TableID), 10),
				},
				Item{
					Path:  routePath + "/metric",
					Value: strconv.FormatUint(uint64(assignment.Route.Metric), 10),
				},
			)
			if assignment.Route.Gateway.IsValid() {
				items = append(
					items,
					Item{
						Path:  routePath + "/gateway",
						Value: assignment.Route.Gateway.String(),
					},
				)
			}
		}

		if !assignment.AcquiredAt.IsZero() {
			items = append(
				items,
				Item{
					Path:  path + "/acquired-at",
					Value: assignment.AcquiredAt.UTC().Format(time.RFC3339Nano),
				},
			)
		}

		for _, deadline := range []struct {
			name string
			at   *time.Time
		}{
			{"renew-at", assignment.RenewAt},
			{"rebind-at", assignment.RebindAt},
			{"preferred-until", assignment.PreferredUntil},
			{"valid-until", assignment.ValidUntil},
		} {
			if deadline.at != nil {
				items = append(
					items,
					Item{
						Path:  path + "/" + deadline.name,
						Value: deadline.at.UTC().Format(time.RFC3339Nano),
					},
				)
			}
		}
	}

	return items
}

func observedAddressesItems(
	base string,
	family string,
	observation string,
	addresses []netstate.CurrentAddr,
) []Item {
	items := make([]Item, 0, len(addresses)*observedAddressBaseFieldCount)

	for _, address := range addresses {
		addressID := stableIdentity(address.CIDR)
		path := base + "/observed-address[id='" + addressID + "']"
		items = append(
			items,
			observedAddressItems(path, addressID, family, observation, address)...,
		)
	}

	return items
}

func observedRoutesItems(base string, routes []netstate.CurrentRoute) []Item {
	var items []Item

	for _, route := range routes {
		routeID := routeIdentity(route)
		path := base + "/observed-route[id='" + routeID + "']"
		items = append(
			items,
			Item{Path: path + "/id", Value: routeID},
			Item{Path: path + "/destination", Value: route.Dest},
			Item{Path: path + "/table-id", Value: strconv.Itoa(route.TableID)},
			Item{Path: path + "/protocol", Value: strconv.Itoa(route.Protocol)},
			Item{Path: path + "/metric", Value: strconv.Itoa(route.Metric)},
			Item{Path: path + "/scope", Value: strconv.Itoa(route.Scope)},
			Item{Path: path + "/route-type", Value: strconv.Itoa(route.Type)},
		)
		if route.Via != "" {
			items = append(items, Item{Path: path + "/via", Value: route.Via})
		}

		if route.Dev != "" {
			items = append(items, Item{Path: path + "/device", Value: route.Dev})
		}

		for _, hop := range route.NextHops {
			hopID := hopIdentity(hop)
			hopPath := path + "/next-hop[id='" + hopID + "']"
			items = append(
				items,
				Item{Path: hopPath + "/id", Value: hopID},
				Item{Path: hopPath + "/index", Value: strconv.Itoa(hop.LinkIndex)},
				Item{Path: hopPath + "/weight", Value: strconv.Itoa(hop.Weight)},
			)
			if hop.Via != "" {
				items = append(items, Item{Path: hopPath + "/via", Value: hop.Via})
			}

			if hop.Dev != "" {
				items = append(items, Item{Path: hopPath + "/device", Value: hop.Dev})
			}
		}
	}

	return items
}

func observedAddressItems(
	path string,
	addressID string,
	family string,
	observation string,
	address netstate.CurrentAddr,
) []Item {
	items := []Item{
		{Path: path + "/id", Value: addressID},
		{Path: path + "/cidr", Value: address.CIDR},
		{Path: path + "/origin", Value: address.Origin},
		{Path: path + "/flags", Value: strconv.Itoa(address.Flags)},
		{Path: path + "/preferred-lifetime", Value: strconv.Itoa(address.PreferredLifetime)},
		{Path: path + "/valid-lifetime", Value: strconv.Itoa(address.ValidLifetime)},
	}
	if family == ipv6Family {
		phase := "unknown"
		if observation == "fresh" {
			phase = observedIPv6AddressPhase(address)
		}

		items = append(items, Item{Path: path + "/phase", Value: phase})
	}

	return items
}

func observedIPv6AddressPhase(address netstate.CurrentAddr) string {
	if address.Flags&netstate.IFAFDADFailed != 0 {
		return "dad-failed"
	}

	if address.Flags&netstate.IFAFTentative != 0 {
		return "tentative"
	}

	if address.ValidLifetime == 0 {
		return "invalid"
	}

	if address.Flags&netstate.IFAFDeprecated != 0 || address.PreferredLifetime == 0 {
		return "deprecated"
	}

	return "usable"
}

func observedRARouterValidity(observation string, routes []netstate.CurrentRoute) string {
	if observation != "fresh" {
		return "unknown"
	}

	for _, route := range routes {
		isDefaultRoute := route.Dest == "default" || route.Dest == "::/0"
		if route.Family == "inet6" && route.TableID == rtTableMain &&
			route.Protocol == rtProtRA && isDefaultRoute && route.Via != "" {
			return "present"
		}
	}

	return "absent"
}

func ownershipFamilyApplyItems(base string, result wanstate.ApplyResult) []Item {
	if result.Result == "" {
		return nil
	}

	path := base + "/last-apply"

	return []Item{
		{Path: path + "/operation", Value: result.Operation},
		{Path: path + "/dependency", Value: result.Dependency},
		{Path: path + "/result", Value: result.Result},
		{Path: path + "/reason", Value: result.Reason},
		{Path: path + "/at", Value: result.At.UTC().Format(time.RFC3339Nano)},
	}
}

func stableIdentity(parts ...string) string {
	digest := sha256.New()

	for _, part := range parts {
		_, _ = digest.Write([]byte(strconv.Itoa(len(part)) + ":" + part))
	}

	return hex.EncodeToString(digest.Sum(nil))
}

func assignmentIdentity(assignment interfaceintent.Assignment) string {
	iaID := "absent"
	if assignment.IAID != nil {
		iaID = strconv.FormatUint(uint64(*assignment.IAID), 10)
	}

	parts := []string{
		assignment.Family,
		string(assignment.Kind),
		assignment.Source,
		string(assignment.Purpose),
		assignment.Value.String(),
		assignment.ClientID,
		assignment.DUID,
		iaID,
	}
	if assignment.Route != nil {
		parts = append(
			parts,
			assignment.Route.Destination.String(),
			assignment.Route.Gateway.String(),
			strconv.FormatUint(uint64(assignment.Route.TableID), 10),
			strconv.FormatUint(uint64(assignment.Route.Metric), 10),
		)
	}

	return stableIdentity(parts...)
}

func hopIdentity(hop netstate.RouteNextHop) string {
	return stableIdentity(strconv.Itoa(hop.LinkIndex), hop.Via, hop.Dev, strconv.Itoa(hop.Weight))
}

func routeIdentity(route netstate.CurrentRoute) string {
	hops := make([]string, 0, len(route.NextHops))
	for _, hop := range route.NextHops {
		hops = append(hops, hopIdentity(hop))
	}

	slices.Sort(hops)
	parts := make([]string, 0, routeIdentityFieldCount+len(hops))
	parts = append(
		parts,
		route.Family,
		route.Dest,
		route.Via,
		route.Dev,
		strconv.Itoa(route.TableID),
		strconv.Itoa(route.Protocol),
		strconv.Itoa(route.Metric),
		strconv.Itoa(route.Scope),
		strconv.Itoa(route.Type),
	)
	parts = append(parts, hops...)

	return stableIdentity(parts...)
}
