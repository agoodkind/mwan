package restconf

import (
	"time"

	"goodkind.io/mwan/core/wanstate"
)

func pathVerdictItems(base string, verdict wanstate.PathVerdict) []Item {
	var items []Item
	if verdict.Dependency != "" {
		items = append(items, Item{Path: base + "/dependency", Value: verdict.Dependency})
	}

	if verdict.Reason != "" {
		items = append(items, Item{Path: base + "/reason", Value: verdict.Reason})
	}

	return items
}

func pathReadinessItems(familyBase string, path wanstate.PathReadiness) []Item {
	if path.State == "" {
		return nil
	}

	base := familyBase + "/path-readiness"
	items := []Item{
		{Path: base + "/state", Value: string(path.State)},
		{Path: base + "/since", Value: path.Since.UTC().Format(time.RFC3339Nano)},
	}

	items = append(items, pathVerdictItems(base, path.PathVerdict)...)
	for _, transition := range path.History {
		entry := base + "/transition[id='" + transition.ID + "']"
		items = append(
			items,
			Item{Path: entry + "/id", Value: transition.ID},
			Item{Path: entry + "/at", Value: transition.At.UTC().Format(time.RFC3339Nano)},
			Item{Path: entry + "/current", Value: string(transition.Current.State)},
		)
		if transition.Previous != "" {
			items = append(
				items,
				Item{Path: entry + "/previous", Value: string(transition.Previous)},
			)
		}

		items = append(items, pathVerdictItems(entry, transition.Current)...)
	}

	return items
}
