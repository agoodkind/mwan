package restconf

import (
	"goodkind.io/mwan/core/bgpsession"
)

func bgpSessionLiveItems(name string, sessions []bgpsession.SessionState) []Item {
	var items []Item

	for _, session := range sessions {
		base := "/ietf-interfaces:interfaces/interface[name='" + name +
			"']/ietf-ip:ipv6/goodkind-mwan-steering:ownership-family-state/bgp-session[name='" + session.Name + "']"

		items = append(
			items,
			Item{Path: base + "/name", Value: session.Name},
			Item{Path: base + "/state", Value: session.FSMState},
			Item{Path: base + "/established", Value: boolValue(session.Established)},
		)
		for _, prefix := range session.Accepted {
			items = append(
				items,
				Item{Path: base + "/accepted-prefix", Value: prefix.String()},
			)
		}

		for _, prefix := range session.Advertised {
			items = append(
				items,
				Item{Path: base + "/advertised-prefix", Value: prefix.String()},
			)
		}

		for _, prefix := range session.Retained {
			items = append(
				items,
				Item{Path: base + "/retained-prefix", Value: prefix.String()},
			)
		}

		for _, rejection := range session.Rejected {
			path := base + "/rejection[prefix='" + rejection.Prefix.String() + "']"
			items = append(
				items,
				Item{Path: path + "/prefix", Value: rejection.Prefix.String()},
				Item{Path: path + "/reason", Value: rejection.Reason},
			)
		}
	}

	return items
}
