package restconf

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/networkjson"
	"goodkind.io/mwan/core/observation/contract"
	"goodkind.io/mwan/core/wanconfig"
	"goodkind.io/mwan/core/wanstate"
)

const (
	bgpPollInterval = 15 * time.Second
	bgpStaleAfter   = 3 * bgpPollInterval

	baseInterfaceStateItems = 4

	steeringPrefix = "goodkind-mwan-steering"

	moduleInterfaces = "ietf-interfaces"
	moduleNAT        = "ietf-nat"
	moduleSteering   = steeringPrefix
)

// PublishedModules lists the YANG modules owned by RESTCONF publication.
var PublishedModules = []string{moduleInterfaces, moduleNAT, moduleSteering}

func ownPublishedModules(ctx context.Context, log *slog.Logger, pub DatastorePublisher) {
	for _, module := range PublishedModules {
		if err := pub.OwnModule(ctx, module); err != nil {
			log.ErrorContext(
				ctx,
				"wanconfig: module ownership failed; serving operational state only",
				"module",
				module,
				"err",
				err,
			)
		}
	}
}

// BGPPeerReader reads internal BGP peer states from the embedded speaker on
// demand when operational state is requested.
type BGPPeerReader = func(ctx context.Context) ([]wanstate.BGPPeer, error)

// RegisterLiveStateProviders registers operational state providers that read
// the latest snapshot from store outside reconciliation.
//
// Callstack: restconf > [RegisterLiveStateProviders]
//
// What it does:
//  1. RegisterLiveStateProviders attaches operational
//     callbacks for interfaces, NAT, and BGP subtrees.
//
// Example root path:
//
//	"/ietf-interfaces:interfaces"
func RegisterLiveStateProviders(
	ctx context.Context,
	log *slog.Logger,
	pub DatastorePublisher,
	store *wanstate.Store,
	gateway wanconfig.Gateway,
	rejections []networkjson.Rejection,
	readBGPPeers BGPPeerReader,
) error {
	interfacesProvider := func(reqCtx context.Context, _ string) ([]Item, error) {
		now := time.Now()
		refreshBGPState(reqCtx, log, store, readBGPPeers, now)

		return InterfacesLiveItems(store.Snapshot(), gateway, rejections, now), nil
	}
	if err := pub.RegisterProvider(
		ctx,
		moduleInterfaces,
		"/ietf-interfaces:interfaces",
		interfacesProvider,
	); err != nil {
		log.ErrorContext(ctx, "wanconfig: register interfaces provider failed", "err", err)

		return fmt.Errorf("register interfaces provider: %w", err)
	}

	natProvider := func(_ context.Context, _ string) ([]Item, error) {
		return NATLiveItems(store.Snapshot(), gateway), nil
	}
	if err := pub.RegisterProvider(ctx, moduleNAT, "/ietf-nat:nat", natProvider); err != nil {
		log.ErrorContext(ctx, "wanconfig: register nat provider failed", "err", err)

		return fmt.Errorf("register nat provider: %w", err)
	}

	log.DebugContext(ctx, "wanconfig: providers registered")

	if err := registerObservationProvider(ctx, pub, store); err != nil {
		return err
	}

	return registerCardMetricsProvider(ctx, pub, store)
}

func refreshBGPState(
	ctx context.Context,
	log *slog.Logger,
	store *wanstate.Store,
	readBGPPeers BGPPeerReader,
	now time.Time,
) {
	if readBGPPeers == nil {
		return
	}

	peers, err := readBGPPeers(ctx)
	if err != nil {
		log.WarnContext(ctx, "wanconfig: read internal BGP peers failed", "err", err)
		previous := store.Snapshot().BGP
		previous.PollSucceeded = false
		store.SetBGP(previous)

		return
	}

	store.SetBGP(wanstate.BGP{
		Peers:         peers,
		ReadAt:        now,
		PollSucceeded: true,
	})
}

func registerObservationProvider(
	ctx context.Context,
	pub DatastorePublisher,
	store *wanstate.Store,
) error {
	observationProvider := func(_ context.Context, _ string) ([]Item, error) {
		return observationLiveItems(store.Snapshot())
	}
	if err := pub.RegisterProvider(
		ctx,
		moduleSteering,
		"/goodkind-mwan-steering:daemon/observation",
		observationProvider,
	); err != nil {
		slog.ErrorContext(ctx, "wanconfig: register observation provider failed", "err", err)

		return fmt.Errorf("register observation provider: %w", err)
	}

	return nil
}

func observationLiveItems(snapshot wanstate.Snapshot) ([]Item, error) {
	if snapshot.ObservationError != nil {
		return nil, snapshot.ObservationError
	}

	var items []Item

	checkIDs := make([]string, 0, len(snapshot.Checks))
	for checkID := range snapshot.Checks {
		checkIDs = append(checkIDs, checkID)
	}

	sort.Strings(checkIDs)

	for _, checkID := range checkIDs {
		state := snapshot.Checks[checkID]
		definition, err := wanconfig.MarshalObservationItems(state.Check, state.IntervalSeconds)
		if err != nil {
			slog.Warn(
				"wanconfig: observation definition could not be projected",
				"check_id",
				checkID,
				"err",
				err,
			)

			return nil, fmt.Errorf("project observation definition: %w", err)
		}

		items = append(items, definition...)

		base := "/goodkind-mwan-steering:daemon/observation/check[id='" +
			checkID + "']"
		resultItems, err := marshalObservationResult(base+"/result", state.Result)
		if err != nil {
			return nil, err
		}

		items = append(items, resultItems...)

		for _, transition := range state.Recent {
			transitionBase := base + "/recent-transition[id='" + transition.ID + "']"
			items = append(
				items,
				Item{Path: transitionBase + "/id", Value: transition.ID},
				Item{Path: transitionBase + "/previous", Value: transition.Previous},
			)
			resultItems, err := marshalObservationResult(
				transitionBase+"/result",
				transition.Result,
			)
			if err != nil {
				return nil, err
			}

			items = append(items, resultItems...)
		}
	}

	return items, nil
}

func marshalObservationResult(base string, result contract.Result) ([]Item, error) {
	encoded, err := json.Marshal(result)
	if err != nil {
		slog.Error(
			"served observation could not be encoded",
			"check_id",
			result.CheckID,
			"err",
			err,
		)

		return nil, fmt.Errorf("encode served observation: %w", err)
	}

	items := []Item{
		{Path: base + "/availability", Value: string(result.Availability)},
		{Path: base + "/outcome", Value: string(result.Outcome)},
		{Path: base + "/reason", Value: result.Reason},
		{Path: base + "/observer-kind", Value: string(result.Observer.Kind)},
		{Path: base + "/machine-id", Value: result.Observer.MachineID},
		{Path: base + "/interface", Value: result.Path.Interface},
		{Path: base + "/connection-id", Value: result.Path.ConnectionID},
		{Path: base + "/router", Value: string(result.Path.Router)},
		{Path: base + "/http-status", Value: strconv.Itoa(result.HTTPStatus)},
		{Path: base + "/ssh-version", Value: result.SSHVersion},
		{Path: base + "/evidence-json", Value: string(encoded)},
	}
	if !result.ObservedAt.IsZero() {
		items = append(
			items,
			Item{
				Path:  base + "/observed-at",
				Value: result.ObservedAt.UTC().Format(time.RFC3339Nano),
			},
		)
	}

	for _, address := range []struct {
		leaf  string
		value netip.Addr
	}{
		{"source", result.Path.Source},
		{"destination", result.Path.Destination},
		{"next-hop", result.Path.NextHop},
		{"public-ip", result.PublicIP},
	} {
		if address.value.IsValid() {
			items = append(
				items,
				Item{Path: base + "/" + address.leaf, Value: address.value.String()},
			)
		}
	}

	return items, nil
}

// InterfacesLiveItems projects interface, ownership,
// routing, health, and BGP state into YANG items.
//
// Callstack: publish > restconf > [live state]
//
// Called by:
//
//	Surface.publishInterfaces (service.go)
//
// What it does:
//  1. Collects ownership, routing, health, BGP, and
//     rejection items from the wanstate snapshot.
//  2. Formats each leaf path under the configured
//     gateway member names.
//
// Example:
//
//	A gateway with ISP-A link up emits operational
//	YANG items for ISP-A state and routes.
func InterfacesLiveItems(
	snap wanstate.Snapshot,
	gateway wanconfig.Gateway,
	rejections []networkjson.Rejection,
	now time.Time,
) []Item {
	items := make([]Item, 0, len(gateway.Members)*8+len(rejections)*3+baseInterfaceStateItems)

	items = append(items, ownershipLiveItems(snap, gateway)...)
	for _, member := range gateway.Members {
		items = append(items, interfaceMemberLiveItems(snap, member)...)
	}

	groupBase := "/ietf-interfaces:interfaces/" + steeringPrefix + ":steering-group/state"

	for _, rejection := range rejections {
		base := groupBase + "/rejected-provider[interface='" + rejection.Interface + "']"
		items = append(
			items,
			Item{Path: base + "/interface", Value: rejection.Interface},
			Item{Path: base + "/reason", Value: rejection.Err.Error()},
		)
		if rejection.Provider != "" {
			items = append(items, Item{Path: base + "/provider", Value: rejection.Provider})
		}
	}

	if snap.TierValid {
		items = append(
			items,
			Item{
				Path:  groupBase + "/active-tier",
				Value: strconv.FormatUint(uint64(snap.ActiveTier), 10),
			},
		)
	}

	stale := !snap.BGP.PollSucceeded || now.Sub(snap.BGP.ReadAt) > bgpStaleAfter
	for _, peer := range snap.BGP.Peers {
		peerBase := groupBase + "/bgp-peer[address='" + peer.Address + "']"
		items = append(
			items,
			Item{Path: peerBase + "/established", Value: boolValue(peer.Established)},
			Item{Path: peerBase + "/stale", Value: boolValue(stale)},
		)
	}

	if snap.IntendedRuleset != "" {
		items = append(
			items,
			Item{
				Path:  groupBase + "/intended-ruleset",
				Value: snap.IntendedRuleset,
			},
		)
	}

	return items
}

func interfaceMemberLiveItems(
	snapshot wanstate.Snapshot,
	member wanconfig.Member,
) []Item {
	base := "/ietf-interfaces:interfaces/interface[name='" + member.Iface +
		"']/" + steeringPrefix + ":steering/state"
	selectionEnabled := config.ConnectionSelectionEnabled(member.SelectionEnabled)
	items := []Item{
		{
			Path:  base + "/administratively-enabled",
			Value: boolValue(selectionEnabled),
		},
	}
	if health, known := snapshot.Health[member.Name]; known {
		items = append(
			items,
			Item{Path: base + "/health", Value: string(health.Verdict)},
			Item{
				Path:  base + "/consecutive-failures",
				Value: strconv.FormatUint(uint64(health.ConsecutiveFailures), 10),
			},
			Item{
				Path:  base + "/probe[family='ipv4']/last-result",
				Value: string(health.V4),
			},
			Item{
				Path:  base + "/probe[family='ipv6']/last-result",
				Value: string(health.V6),
			},
		)
		if !health.LastTransition.IsZero() {
			items = append(
				items,
				Item{
					Path:  base + "/last-transition",
					Value: health.LastTransition.UTC().Format(time.RFC3339),
				},
			)
		}
	}

	if routing, known := snapshot.Routing[member.Name]; known {
		items = append(
			items,
			Item{
				Path:  base + "/carrying",
				Value: boolValue(selectionEnabled && routing.Carrying),
			},
		)
		items = append(items, ownedAddressItems(member, routing.OwnedAddresses)...)
	}

	if translation, known := snapshot.Translation[member.Name]; known {
		if member.TranslationV4 != nil {
			items = append(items, translationLiveItems(member.Iface, "ipv4", translation.V4)...)
		}

		if member.TranslationV6 != nil {
			items = append(items, translationLiveItems(member.Iface, "ipv6", translation.V6)...)
		}
	}

	return items
}

func ownedAddressItems(member wanconfig.Member, owned []netip.Addr) []Item {
	if len(owned) == 0 {
		return nil
	}

	base := "/ietf-interfaces:interfaces/interface[name='" + member.Iface + "']/" + steeringPrefix + ":wan"
	items := make([]Item, 0, len(owned)+1)
	providerName := member.ProviderName
	if providerName == "" {
		providerName = member.Name
	}

	items = append(items, Item{Path: base + "/name", Value: providerName})

	for _, address := range owned {
		items = append(items, Item{Path: base + "/owned-address", Value: address.String()})
	}

	return items
}

func translationLiveItems(
	iface string,
	family string,
	state wanstate.FamilyTranslation,
) []Item {
	base := "/ietf-interfaces:interfaces/interface[name='" + iface +
		"']/ietf-ip:" + family + "/goodkind-mwan-steering:translation/state"
	items := []Item{{Path: base + "/ready", Value: boolValue(state.Ready)}}
	if state.Reason != "" {
		items = append(items, Item{Path: base + "/reason", Value: state.Reason})
	}

	if state.InternalPrefix.IsValid() {
		items = append(
			items,
			Item{
				Path:  base + "/resolved-internal-prefix",
				Value: state.InternalPrefix.String(),
			},
		)
	}

	if state.ExternalPrefix.IsValid() {
		items = append(
			items,
			Item{
				Path:  base + "/resolved-external-prefix",
				Value: state.ExternalPrefix.String(),
			},
		)
	}

	return items
}

// NATLiveItems projects translation readiness and delegated NPTv6 prefix
// mappings from snap into /ietf-nat:nat YANG items.
//
// Callstack: restconf > [NATLiveItems]
//
// What it does:
//  1. Emits kernel-present flags for NAT44 members
//     and prefix mappings for NPTv6 members.
//
// Example item path:
//
//	"/ietf-nat:nat/instances/instance[id='1']/mwan-steering:kernel-present"
func NATLiveItems(snap wanstate.Snapshot, gateway wanconfig.Gateway) []Item {
	var items []Item

	for _, member := range gateway.Members {
		state, known := snap.Translation[member.Name]
		if !known {
			continue
		}

		if member.TranslationV4 != nil && member.TranslationV4.Mode != config.TranslationNative {
			items = append(
				items,
				Item{
					Path: fmt.Sprintf(
						"/ietf-nat:nat/instances/instance[id='%d']/%s:kernel-present",
						member.TranslationIDV4,
						steeringPrefix,
					),
					Value: boolValue(state.V4.Ready),
				},
			)
		}

		if member.TranslationV6 != nil && member.TranslationV6.Mode == config.TranslationNPTv6 {
			base := fmt.Sprintf("/ietf-nat:nat/instances/instance[id='%d']", member.TranslationIDV6)
			items = append(
				items,
				Item{
					Path:  base + "/" + steeringPrefix + ":kernel-present",
					Value: boolValue(state.V6.Ready),
				},
			)
			if member.TranslationV6.NPT != nil &&
				member.TranslationV6.NPT.ExternalSource == config.PrefixDelegated &&
				state.V6.Ready &&
				state.V6.InternalPrefix.IsValid() &&
				state.V6.ExternalPrefix.IsValid() &&
				state.V6.InternalPrefix.Addr().Is6() &&
				state.V6.ExternalPrefix.Addr().Is6() &&
				state.V6.InternalPrefix.Bits() == state.V6.ExternalPrefix.Bits() {
				path := base + "/policy[id='1']/nptv6-prefixes[internal-ipv6-prefix='" + state.V6.InternalPrefix.String() + "']"
				items = append(
					items,
					Item{
						Path:  path + "/external-ipv6-prefix",
						Value: state.V6.ExternalPrefix.String(),
					},
				)
			}
		}
	}

	return items
}

func boolValue(value bool) string {
	if value {
		return "true"
	}

	return "false"
}
